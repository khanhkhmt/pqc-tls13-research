DEPS   ?= ../../../.deps
BUILD  ?= $(DEPS)/bin
CC      = gcc
CFLAGS ?= -O2 -std=gnu11 -Wall -Wextra
INC     = -I$(DEPS)/openssl/include -I$(DEPS)/liboqs/include
LIB     = -L$(DEPS)/openssl/lib -L$(DEPS)/liboqs/lib -Wl,-rpath,$(abspath $(DEPS))/openssl/lib:$(abspath $(DEPS))/liboqs/lib

all: $(BUILD)/bench_primitives $(BUILD)/tls_bench

$(BUILD)/bench_primitives: bench_primitives.c common.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INC) -o $@ $< $(LIB) -loqs -lcrypto -lpthread

$(BUILD)/tls_bench: tls_bench.c common.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INC) -o $@ $< $(LIB) -lssl -lcrypto
