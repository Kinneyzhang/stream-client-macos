.PHONY: rust rust-release swift swift-release test test-rust test-swift app run clean

RUST_DIR := rust
SWIFT_DIR := swift

rust:
	MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --manifest-path $(RUST_DIR)/Cargo.toml
	touch $(SWIFT_DIR)/Sources/CStreamClientCore/shim.c

rust-release:
	MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --manifest-path $(RUST_DIR)/Cargo.toml --release
	touch $(SWIFT_DIR)/Sources/CStreamClientCore/shim.c

swift: rust-release
	cd $(SWIFT_DIR) && swift build

swift-release: rust-release
	cd $(SWIFT_DIR) && swift build -c release

test-rust:
	cargo test --manifest-path $(RUST_DIR)/Cargo.toml

test-swift: rust-release
	cd $(SWIFT_DIR) && swift run StreamClientVerify

test: test-rust test-swift

app:
	./scripts/bundle-app.sh release

app-debug:
	./scripts/bundle-app.sh debug

run: app-debug
	open build/StreamClient.app

clean:
	cargo clean --manifest-path $(RUST_DIR)/Cargo.toml
	cd $(SWIFT_DIR) && swift package clean
	rm -rf build
