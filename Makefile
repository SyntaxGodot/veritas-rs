
.PHONY: help build check test test-verbose fmt fmt-check lint clean \
        audit deny doc bench release verify

CARGO := cargo
RUSTFLAGS ?=

help:
	@echo "VERITAS-RS Development Commands"
	@echo ""
	@echo "  make build       Build workspace"
	@echo "  make check       Check workspace"
	@echo "  make test        Run all tests"
	@echo "  make fmt         Format Rust code"
	@echo "  make fmt-check   Check formatting"
	@echo "  make lint        Run Clippy"
	@echo "  make doc         Generate documentation"
	@echo "  make audit       Audit dependencies"
	@echo "  make deny        Check dependency policies"
	@echo "  make bench       Run benchmarks"
	@echo "  make clean       Remove build artifacts"
	@echo "  make verify      Run all standard checks"

build:
	$(CARGO) build --workspace

check:
	$(CARGO) check --workspace --all-targets

test:
	$(CARGO) test --workspace

test-verbose:
	$(CARGO) test --workspace -- --nocapture

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

lint:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

doc:
	$(CARGO) doc --workspace --no-deps

audit:
	$(CARGO) audit

deny:
	$(CARGO) deny check

bench:
	$(CARGO) bench --workspace

release:
	$(CARGO) build --workspace --release

clean:
	$(CARGO) clean

verify: fmt-check check test lint
	@echo "VERITAS-RS verification checks completed."
