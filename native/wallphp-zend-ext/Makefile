# Direct deterministic builder for whalephp.so against the active php-config
# Builds Rust static library (libwallphp_crypto.a) + compiles whalephp_phpX.Y.so into ../../bin/native/

PHP_CONFIG ?= php-config
CC ?= cc
RUST_DIR := ../wallphp-crypto-rs
RUST_LIB := $(RUST_DIR)/target/release/libwallphp_crypto.a
OUT_DIR ?= ../../bin/native
PHP_VER := $(shell $(PHP_CONFIG) --version | cut -d. -f1,2)
PHP_INCLUDES := $(shell $(PHP_CONFIG) --includes)
OUT_SO := $(OUT_DIR)/whalephp_php$(PHP_VER).so
OUT_LINK := $(OUT_DIR)/whalephp.so

.PHONY: all clean

all: $(OUT_SO)

$(RUST_LIB): $(RUST_DIR)/Cargo.toml $(wildcard $(RUST_DIR)/src/*.rs) $(wildcard $(RUST_DIR)/src/bin/*.rs)
	cargo build --manifest-path $(RUST_DIR)/Cargo.toml --release

$(OUT_SO): wallphp_loader.c wallphp_bytecode.c wallphp_bytecode.h php_wallphp_loader.h $(RUST_DIR)/include/wallphp_crypto.h $(RUST_LIB)
	mkdir -p $(OUT_DIR)
	$(CC) -O2 -fPIC -ffunction-sections -fdata-sections -shared -Wall -Wextra -Wno-unused-parameter -DCOMPILE_DL_WHALEPHP=1 \
		$(PHP_INCLUDES) -I$(RUST_DIR)/include \
		wallphp_loader.c wallphp_bytecode.c $(RUST_LIB) \
		-Wl,--gc-sections -lcrypto -lpthread -ldl -lm \
		-o $(OUT_SO)
	strip --strip-unneeded $(OUT_SO) || true
	cp -f $(OUT_SO) $(OUT_LINK)
	cp -f $(RUST_DIR)/target/release/wallphp-encoder $(OUT_DIR)/wallphp-encoder

clean:
	rm -f $(OUT_DIR)/whalephp*.so $(OUT_DIR)/wallphp_loader*.so $(OUT_DIR)/wallphp-encoder
