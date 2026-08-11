# Copyright (c) 2024 The Pirate Chain developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php.

CXX      ?= g++
CXXSTD   := -std=c++17
PKGS     := openssl libevent libevent_pthreads libevent_openssl
PKG_CFLAGS := $(shell pkg-config --cflags $(PKGS))
PKG_LIBS   := $(shell pkg-config --libs $(PKGS))

WARNFLAGS := -Wall -Wextra
HARDENING := -D_FORTIFY_SOURCE=2 -fstack-protector-strong
CXXFLAGS  ?= -O2 -g
override CXXFLAGS += $(CXXSTD) $(WARNFLAGS) $(HARDENING) $(PKG_CFLAGS) -Isrc
LDFLAGS   ?=
override LDFLAGS += -pthread
LDLIBS    := $(PKG_LIBS)

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin

SRCS := $(wildcard src/*.cpp)
OBJS := $(SRCS:src/%.cpp=build/%.o)
DEPS := $(OBJS:.o=.d)

BIN := pirate-seeder

.PHONY: all clean install asan

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

build/%.o: src/%.cpp | build
	$(CXX) $(CXXFLAGS) -MMD -MP -c -o $@ $<

build:
	mkdir -p build

-include $(DEPS)

# Debug build with sanitizers - not for production use, just for catching
# memory-safety/UB regressions locally (this is exactly the class of bug
# that the original bitcoin-seeder-derived code this was rewritten from
# never checked for).
asan: CXXFLAGS := $(CXXSTD) $(WARNFLAGS) $(PKG_CFLAGS) -Isrc -O0 -g -fsanitize=address,undefined
asan: LDFLAGS += -fsanitize=address,undefined
asan: clean $(BIN)

install: $(BIN)
	install -D -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)

clean:
	rm -rf build $(BIN)
