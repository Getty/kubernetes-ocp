# OCP Makefile

# Docker image name
IMAGE ?= raudssus/ocp
TAG ?= latest

# What the test targets run. Override for a single file:
#   make test TESTS=t/33-registry-manifests.t
TESTS ?= t/

# The suite inside the image, i.e. against the dependency stand that
# cpanfile.snapshot pins and the image installs, with the working tree mounted
# at /src.
#
# Only the dependencies come from the image; lib/, bin/ and share/ all come
# from the mount. `prove -l` puts /src/lib on @INC, and OCP::Share resolves
# share/ next to the running test, so a test file under /src/t reaches
# /src/share (ADR 0023). Verified: OCP.pm -> /src/lib/OCP.pm, share ->
# /src/share, Kubernetes::REST -> the image's local-lib.
#
# Mounted read-only: the suite writes only into File::Temp directories, and a
# mount that cannot be written cannot be dirtied by a test that gets that
# wrong. It also makes the uid mismatch between the image's `ocp` user and the
# checkout's owner a non-issue.
#
# $(CURDIR), not $(PWD): make knows its own directory even under `make -C`,
# the inherited PWD does not.
#
# A test file that hangs ends after TEST_TIMEOUT seconds instead of stalling
# the run (k467): t/lib/OCPTest/Watchdog.pm, preloaded into every perl of the
# run through PERL5OPT, arms itself in each test file, names the file on
# STDERR when it kills it, and prove counts the file as failed. A watchdog
# process, not alarm(), so tests that set their own alarm keep it. 0 = off:
#   make test TESTS=t/400-one-shape-check.t TEST_TIMEOUT=0
TEST_TIMEOUT ?= 300
DOCKER_PROVE = docker run --rm -v $(CURDIR):/src:ro -w /src \
	-e OCP_TEST_TIMEOUT=$(TEST_TIMEOUT) \
	-e PERL5OPT='-I/src/t/lib -MOCPTest::Watchdog' \
	--entrypoint prove $(IMAGE):$(TAG)

.PHONY: all build test test-v test-host test-lab clean docker-test docker-push docker-release \
        snapshot smoke build-image vendor vendor-list vendor-siblings

all: build

# Build Docker image for the architecture of this machine. vendor/ORDER is an
# order-only prerequisite: a fresh checkout runs `make vendor` once, after
# that the build reuses vendor/ as it is. Refresh it with `make vendor`.
build: | vendor/ORDER
	docker build -t $(IMAGE):$(TAG) -t $(IMAGE):latest .

# ─── vendor: unreleased sibling dists into the image (k222) ──────────────────
# Only the local state counts: a fix that sits in a sibling dist but is not on
# CPAN yet still belongs in the image. VENDOR names sibling checkouts under
# SIBLINGS_DIR, in install order (a dist before the ones that need it).
# `make vendor` dzil-builds each one into vendor/ and writes the tarball names
# to vendor/ORDER, one per line; the Dockerfile installs them in that order,
# ahead of the cpanfile.snapshot pass, into the same contained local-lib.
#
# Each sibling is built from its committed HEAD in a throwaway clone, never in
# its own working tree: uncommitted work is not vendored (a warning says so),
# and no tarball or .build/ lands in a checkout another agent may be using.
#
# Back to CPAN-only: `make vendor VENDOR=` leaves an empty vendor/ (.keep and
# an empty ORDER), and the Dockerfile then installs nothing from it.
#
# The default is what cpanfile pins beyond cpanfile.snapshot (k406): cpanfile
# pins each sibling at the version its tree releases next, the snapshot pins
# only what CPAN has, and t/222-vendor.t holds VENDOR to exactly the siblings
# in between. Pending, none of them on CPAN yet:
#   io-k8s-p5        IO::K8s 1.114
#   kubernetes-rest  Kubernetes::REST 1.115
#   p5-crypt-age     Crypt::Age 0.006
#   p5-file-sops     File::SOPS 0.006
#   p5-www-hetzner   WWW::Hetzner 0.103
#   rex-rancher      Rex::Rancher 0.005
# In install order: Kubernetes::REST needs IO::K8s, File::SOPS needs
# Crypt::Age, Rex::Rancher needs IO::K8s and Kubernetes::REST. An entry falls
# out on its release day, together with the snapshot moving to that release.
# CI vendors this same list; a name needs its GitHub home in SIBLING_HOMES
# below, nothing in ci.yml. One line: t/222 rewrites it to test the CI step.
VENDOR ?= io-k8s-p5 kubernetes-rest p5-crypt-age p5-file-sops p5-www-hetzner rex-rancher

# SIBLINGS_DIR is where the sibling checkouts live: by default the directory
# that holds the main checkout, i.e. <dir> when git's common dir is
# <dir>/<checkout>/.git -- ~/dev for ~/dev/kubernetes-ocp and for each of its
# worktrees under .claude/worktrees/, where `..` would name .claude/worktrees/
# (k406). Without git, or with a common dir that is no <checkout>/.git, it is
# `..`. Given on the command line or in the environment, it wins (CI sets it).
SIBLINGS_DIR ?= $(or $(abspath $(patsubst %/.git,%/..,$(filter /%/.git,$(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)))),..)

vendor/ORDER:
	@$(MAKE) --no-print-directory vendor

vendor:
	@rm -rf $(CURDIR)/vendor && mkdir -p $(CURDIR)/vendor
	@touch $(CURDIR)/vendor/.keep $(CURDIR)/vendor/ORDER
	@set -e; for s in $(VENDOR); do \
	  d="$(SIBLINGS_DIR)/$$s"; \
	  if ! git -C "$$d" rev-parse --git-dir >/dev/null 2>&1; then \
	    echo "[vendor] $$s: no git checkout at $$d" >&2; exit 1; \
	  fi; \
	  if [ -n "$$(git -C "$$d" status --porcelain --untracked-files=no)" ]; then \
	    echo "[vendor] $$s: uncommitted changes in $$d are NOT vendored" >&2; \
	  fi; \
	  w="$$(mktemp -d)"; \
	  git clone -q "$$d" "$$w/$$s"; \
	  echo "[vendor] dzil build $$s ($$(git -C "$$w/$$s" describe --tags --always))"; \
	  ( cd "$$w/$$s" && dzil build >"$$w/dzil.log" 2>&1 ) \
	    || { cat "$$w/dzil.log" >&2; rm -rf "$$w"; exit 1; }; \
	  tgz="$$(cd "$$w/$$s" && ls *.tar.gz)"; \
	  mv "$$w/$$s/$$tgz" "$(CURDIR)/vendor/"; \
	  echo "$$tgz" >> "$(CURDIR)/vendor/ORDER"; \
	  rm -rf "$$w"; \
	done
	@echo "[vendor] install order:"; sed 's/^/  /' $(CURDIR)/vendor/ORDER

# ─── the same VENDOR list in CI (k404) ───────────────────────────────────────
# A runner has no sibling checkouts, so the CI vendor job clones them before
# it runs `make vendor`. It takes the list from here (`make -s vendor-list`)
# and carries no copy of its own: what CI builds and what a local build
# vendors cannot drift apart. VENDOR empty: the job clones nothing and installs
# no Dist::Zilla.
#
# `make vendor-siblings` clones each VENDOR entry from its GitHub home into
# SIBLINGS_DIR: the default branch with its full history, so dzil reads the
# version from the tags. SIBLING_HOMES maps a sibling's directory name to its
# owner/repo; a VENDOR entry without a home stops the clone and names the
# sibling -- add it here. git refuses to clone into a directory that is not
# empty, so the real checkouts under the default SIBLINGS_DIR stay untouched
# if this runs outside CI.
SIBLING_HOMES = \
	io-k8s-p5=pplu/io-k8s-p5 \
	kubernetes-rest=pplu/kubernetes-rest \
	p5-crypt-age=Getty/p5-crypt-age \
	p5-file-sops=Getty/p5-file-sops \
	p5-moox-cmd=Getty/p5-moox-cmd \
	p5-net-async-kubernetes=Getty/p5-net-async-kubernetes \
	p5-www-hetzner=Getty/p5-www-hetzner \
	rex-gpu=Getty/rex-gpu \
	rex-libssh=Getty/rex-libssh \
	rex-rancher=Getty/rex-rancher
SIBLINGS_REMOTE ?= https://github.com

vendor-list:
	@echo '$(strip $(VENDOR))'

vendor-siblings:
	@set -e; for s in $(VENDOR); do \
	  repo=; \
	  for h in $(SIBLING_HOMES); do \
	    case "$$h" in "$$s="*) repo="$${h#*=}" ;; esac; \
	  done; \
	  if [ -z "$$repo" ]; then \
	    echo "[vendor] $$s: no GitHub home in the Makefile's SIBLING_HOMES" >&2; exit 1; \
	  fi; \
	  echo "[vendor] clone $$s from $(SIBLINGS_REMOTE)/$$repo"; \
	  git clone -q "$(SIBLINGS_REMOTE)/$$repo.git" "$(SIBLINGS_DIR)/$$s"; \
	done

# Run the suite against the pinned dependencies inside the image. THIS is the
# binding result — the same perl and the same module versions the release
# ships, so a green here means the artifact is green.
#
# It goes through `build` on purpose: an image that has not been rebuilt since
# cpanfile.snapshot moved is the same lie as a host that was never updated for
# it, one layer further out. Fully cached that costs about a second; when the
# pin has actually moved it costs a dependency install, which is the point.
test: build
	$(DOCKER_PROVE) -l $(TESTS)

# Same run, verbose
test-v: build
	$(DOCKER_PROVE) -lv $(TESTS)

# The suite against whatever CPAN happens to be installed on this machine.
# Fast and fine while iterating, but its result does NOT bind: it is neither
# the perl nor the module versions that ship. On 2026-08-15 this run went from
# green to red between morning and evening without a line of the repo
# changing, because a newer Kubernetes::REST than the snapshot pins had been
# installed on the host (k79). The reverse is worse and silent: a host
# that stays on an old version keeps this green while the image is broken.
test-host:
	prove -l $(TESTS)

# Clean build artifacts
clean:
	docker rmi ocp 2>/dev/null || true

# Regenerate cpanfile.snapshot inside Docker (never on host).
# Installs system deps (libssh-dev etc) + carton, then runs carton install
# with the project mounted so the refreshed snapshot lands on the host.
#
# Runs the container as root because apt-get install needs it, then chowns
# the files carton writes (cpanfile.snapshot + local/) back to the host
# uid:gid so the operator can edit them without sudo. The host ids are
# passed in as env vars; chown accepts numeric ids that are not in the
# container's /etc/passwd, so this works on a clean tree without a
# matching user being created.
#
# Not handled here: local/ that is already root-owned from older runs.
# Clean that up with `sudo chown -R $$UID:$$GID local/` before re-running.
snapshot:
	docker run --rm -v $(PWD):/work -w /work \
	  -e HOST_UID=$(shell id -u) -e HOST_GID=$(shell id -g) \
	  perl:5.42.3-slim-trixie bash -c \
	  'apt-get update -qq && apt-get install -y --no-install-recommends \
	    libssh-dev libssl-dev libexpat1-dev zlib1g-dev \
	    build-essential pkg-config && \
	   cpanm --notest Carton && carton install && \
	   chown -R "$$HOST_UID:$$HOST_GID" /work/cpanfile.snapshot /work/local'

# Check that the built image starts and its entrypoint answers. This is a
# smoke test of the artifact, NOT a run of the suite — `make test` is that.
docker-test: build
	docker run --rm $(IMAGE):$(TAG) --help
	@echo "Docker image works!"

# Full bootstrap against a real machine. Wipes the cluster on SMOKE_HOST,
# which is why there is no default:
#   make smoke SMOKE_HOST=reuben.cihq [SMOKE_DIST=k3s] [SMOKE_KEEP=1]
smoke:
	@xt/smoke.sh

# The live test of the six-VM lab (xt/test-lab.t, docs/test-lab.md, k479): every
# setup OCP can run against the lab. NEVER part of `make test`. Without OCP_LAB=1
# it skips whole; with it, the OCP_LAB_* variables (docs/test-lab.md has the
# list) say where the lab is and how to reset it. They are passed through by
# name, so only the ones set in the calling environment reach the container.
#
#   OCP_LAB=1 OCP_LAB_CP_HOSTS=... make test-lab [TESTS=xt/test-lab.t]
#
# Like `make test` it runs the working tree (mounted at /src) on the image's
# dependencies. Unlike it, the tree is mounted read-only but the container needs
# the network: --network host lets it reach the lab subnet and use the host's
# name resolution; LAB_DOCKER_ARGS replaces that (and is where a hook's scripts
# get mounted: LAB_DOCKER_ARGS="--network host -v $PWD/lab:/lab:ro"). The SSH
# key OCP_LAB_SSH_KEY is mounted read-only at the same path, so the variable
# means the same inside; it must be readable by uid 1000, the image's ocp user,
# like the key of `make smoke`. No watchdog: a scenario takes as long as a
# cluster takes, OCP_LAB_TIMEOUT bounds each ocp command instead.
LAB_DOCKER_ARGS ?= --network host
LAB_TESTS ?= xt/test-lab.t
LAB_ENV = OCP_LAB OCP_LAB_CP_HOSTS OCP_LAB_WORKER_HOSTS OCP_LAB_API_NAME \
	OCP_LAB_SSH_KEY OCP_LAB_RESET_CMD OCP_LAB_STOP_CMD OCP_LAB_START_CMD \
	OCP_LAB_DIST OCP_LAB_ONLY OCP_LAB_KEEP OCP_LAB_VM_PREFIX OCP_LAB_TIMEOUT
test-lab: build
	@set --; \
	 [ -z "$$OCP_LAB_SSH_KEY" ] || set -- -v "$$OCP_LAB_SSH_KEY:$$OCP_LAB_SSH_KEY:ro"; \
	 docker run --rm $(LAB_DOCKER_ARGS) "$$@" \
	   -v $(CURDIR):/src:ro -w /src \
	   $(foreach v,$(LAB_ENV),-e $(v)) \
	   --entrypoint prove $(IMAGE):$(TAG) -lv $(LAB_TESTS)

# Build the image for this machine's architecture and push it to Docker Hub.
# Needs the maintainer's explicit go-ahead.
docker-push: build
	docker push $(IMAGE):$(TAG)
	docker push $(IMAGE):latest

# Build the image for this machine's architecture and push it to Docker Hub
# under its version tag. Needs the maintainer's explicit go-ahead.
docker-release: build
	docker push $(IMAGE):$(TAG)
	docker push $(IMAGE):latest
	@echo "Released $(IMAGE):$(TAG)"

# Build the OCP image using share/bin/ocp-build-image — build only, nothing is
# pushed. The script runs standalone (CI does not need `make`), accepts
# overrides via --repo and --tag, and prints rather than executes under
# --dry-run. `--no-push` is spelled out so this target never pushes, whatever
# the script's default. Pushing is `share/bin/ocp-build-image --push` and,
# like `make docker-push`, needs the maintainer's explicit go-ahead.
build-image: | vendor/ORDER
	share/bin/ocp-build-image --no-push
