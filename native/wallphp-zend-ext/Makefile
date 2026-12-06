# Deterministic hardened builder for WhalePHP v2.0.0 Zend extension
# Builds:
#   1. Rust static library (libwallphp_crypto.a) + wallphp-encoder (0 external crates)
#   2. Production runtime-only loader: bin/native/whalephp_phpX.Y.so + whalephp.so
#      (-DWHALEPHP_RUNTIME_ONLY=1, 0 AST serializer code, EXACTLY 1 exported ELF symbol: get_module)
#   3. Workstation/CI builder extension: bin/native/whalephp_builder_phpX.Y.so + whalephp_builder.so
#      (includes whalephp_compile_bytecode for WPHPBC04/WPHPBC03/WPHPBC02 compilation)

PHP_CONFIG ?= php-config
CC ?= cc
RUST_DIR := ../wallphp-crypto-rs
RUST_LIB := $(RUST_DIR)/target/release/libwallphp_crypto.a
OUT_DIR ?= ../../bin/native
PHP_VER := $(shell $(PHP_CONFIG) --version | cut -d. -f1,2)
PHP_INCLUDES := $(shell $(PHP_CONFIG) --includes)

OUT_RUNTIME_SO := $(OUT_DIR)/whalephp_php$(PHP_VER).so
OUT_RUNTIME_LINK := $(OUT_DIR)/whalephp.so
OUT_BUILDER_SO := $(OUT_DIR)/whalephp_builder_php$(PHP_VER).so
OUT_BUILDER_LINK := $(OUT_DIR)/whalephp_builder.so

HARDEN_CFLAGS := -O2 -fPIC -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
	-ffunction-sections -fdata-sections -shared -Wall -Wextra -Wno-unused-parameter \
	-DCOMPILE_DL_WHALEPHP=1
HARDEN_LDFLAGS := -Wl,--version-script=whalephp.map -Wl,--exclude-libs,ALL \
	-Wl,--gc-sections -Wl,-z,relro,-z,now

.PHONY: all clean check-exports

all: $(OUT_RUNTIME_SO) $(OUT_BUILDER_SO)

$(RUST_LIB): $(RUST_DIR)/Cargo.toml $(wildcard $(RUST_DIR)/src/*.rs) $(wildcard $(RUST_DIR)/src/bin/*.rs)
	cargo build --manifest-path $(RUST_DIR)/Cargo.toml --release

$(OUT_RUNTIME_SO): wallphp_loader.c wallphp_bytecode.c wallphp_bytecode.h php_wallphp_loader.h whalephp.map $(RUST_DIR)/include/wallphp_crypto.h $(RUST_LIB)
	mkdir -p $(OUT_DIR)
	$(CC) $(HARDEN_CFLAGS) -DWHALEPHP_RUNTIME_ONLY=1 \
		$(PHP_INCLUDES) -I$(RUST_DIR)/include \
		wallphp_loader.c wallphp_bytecode.c $(RUST_LIB) \
		$(HARDEN_LDFLAGS) -lcrypto -lpthread -ldl -lm \
		-o $(OUT_RUNTIME_SO)
	strip --strip-unneeded $(OUT_RUNTIME_SO) || true
	cp -f $(OUT_RUNTIME_SO) $(OUT_RUNTIME_LINK)
	cp -f $(RUST_DIR)/target/release/wallphp-encoder $(OUT_DIR)/wallphp-encoder

$(OUT_BUILDER_SO): wallphp_loader.c wallphp_bytecode.c wallphp_bytecode.h php_wallphp_loader.h whalephp.map $(RUST_DIR)/include/wallphp_crypto.h $(RUST_LIB)
	mkdir -p $(OUT_DIR)
	$(CC) $(HARDEN_CFLAGS) \
		$(PHP_INCLUDES) -I$(RUST_DIR)/include \
		wallphp_loader.c wallphp_bytecode.c $(RUST_LIB) \
		$(HARDEN_LDFLAGS) -lcrypto -lpthread -ldl -lm \
		-o $(OUT_BUILDER_SO)
	strip --strip-unneeded $(OUT_BUILDER_SO) || true
	cp -f $(OUT_BUILDER_SO) $(OUT_BUILDER_LINK)

check-exports: $(OUT_RUNTIME_SO) $(OUT_BUILDER_SO)
	@for so in $(OUT_RUNTIME_SO) $(OUT_BUILDER_SO); do \
		syms=$$(nm -D --defined-only "$$so" | awk '{print $$3}' | sort); \
		if [ "$$syms" != "get_module" ]; then \
			echo "ERROR: $$so exports unexpected dynamic symbols:" >&2; \
			echo "$$syms" >&2; \
			exit 1; \
		fi; \
		echo "OK: $$so exports strictly 1 symbol (get_module)"; \
	done

clean:
	rm -f $(OUT_DIR)/whalephp*.so $(OUT_DIR)/wallphp_loader*.so $(OUT_DIR)/wallphp-encoder
