# PStdLib Makefile

NAME := pstdlib
SRC_DIR := src
INC_DIR := inc
MAIN_BUILD_DIR := build
BIN_DIR := bin

# Detect OS & ARCH
OS := $(shell uname -s | tr A-Z a-z)
ARCH := $(shell uname -m)

# Build Directories
BUILD_DIR := $(MAIN_BUILD_DIR)/$(OS)

# Default build type
EXTRA ?= -ffast-math -DNDEBUG
OPT_LEVEL ?= 3

# Compiler
CC := gcc
AR := ar

CFLAGS := -nostdlib -nostartfiles -fno-stack-protector -fno-profile-arcs -fno-test-coverage -ffreestanding -I$(INC_DIR) -fPIC -Wall -Wextra -O$(OPT_LEVEL) $(EXTRA)
LDFLAGS := -nostartfiles -nostdlib -ffreestanding -shared -fPIC
LDENDFLAGS :=

# Architecture Optimised Directory
ARCH_DIR := $(SRC_DIR)/arch/$(ARCH)
UNIVERSAL_ARCH_DIR := $(SRC_DIR)/arch/universal
ARCH_SPECIFIC_SRCS := $(wildcard $(ARCH_DIR)/*.c)
UNIVERSAL_ARCH_SRCS := $(wildcard $(UNIVERSAL_ARCH_DIR)/*.c)

# Sources / Objects
SRCS := $(wildcard $(SRC_DIR)/*.c)
OBJS := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRCS))
SRCS_ASM := $(filter-out $(SRC_DIR)/asm/$(ARCH)/$(OS)/psrt.S,$(wildcard $(SRC_DIR)/asm/$(ARCH)/$(OS)/*.S))
OBJS_ASM := $(patsubst $(SRC_DIR)/asm/$(ARCH)/$(OS)/%.S,$(BUILD_DIR)/asm/$(ARCH)/$(OS)/%.o,$(SRCS_ASM))
SRCS_PSRT := $(SRC_DIR)/asm/$(ARCH)/$(OS)/psrt.S

UNIVERSAL_ARCH_NAMES := $(notdir $(UNIVERSAL_ARCH_SRCS))
ARCH_SRCS := $(foreach src,$(UNIVERSAL_ARCH_SRCS),$(if $(wildcard $(ARCH_DIR)/$(notdir $(src))),$(ARCH_DIR)/$(notdir $(src)),$(src)))
ARCH_ONLY_SRCS := $(foreach src,$(ARCH_SPECIFIC_SRCS),$(if $(filter $(notdir $(src)),$(UNIVERSAL_ARCH_NAMES)),,$(src)))
ARCH_SRCS += $(ARCH_ONLY_SRCS)
ARCH_OBJS := $(addprefix $(BUILD_DIR)/arch/$(ARCH)/,$(notdir $(ARCH_SRCS:.c=.o)))

# Output
OUT_LIB_PREFIX := lib
OUT_LIB_EXTENSION := so

OUT_DIR := $(BIN_DIR)/$(OS)/$(ARCH)
OUT_LIB := $(OUT_DIR)/$(OUT_LIB_PREFIX)$(NAME).$(OUT_LIB_EXTENSION)
OUT_PSRT := $(OUT_DIR)/psrt.o

FREESTANDING_LIB := $(BIN_DIR)/freestanding/$(ARCH)/$(OUT_LIB_PREFIX)$(NAME).a

# Colors
ifeq ($(shell command -v tput >/dev/null 2>&1 && echo yes),yes)
	C_RED := $(shell tput -Txterm setaf 1)
	C_GREEN := $(shell tput -Txterm setaf 2)
	C_YELLOW := $(shell tput -Txterm setaf 3)
	C_BLUE := $(shell tput -Txterm setaf 4)
	C_MAGENTA := $(shell tput -Txterm setaf 5)
	C_CYAN := $(shell tput -Txterm setaf 6)
	C_WHITE := $(shell tput -Txterm setaf 7)
	C_RESET := $(shell tput -Txterm sgr0)
else
	C_RED := \033[31m
	C_GREEN := \033[32m
	C_YELLOW := \033[33m
	C_BLUE := \033[34m
	C_MAGENTA := \033[35m
	C_CYAN := \033[36m
	C_WHITE := \033[37m
	C_RESET := \033[0m
endif

.PHONY: all clean help build_win dirs

ifeq ($(OS),freestanding)
all: dirs $(OUT_LIB) $(OUT_PSRT)
else
all: dirs $(OUT_LIB) $(OUT_PSRT) $(FREESTANDING_LIB)
endif
	@printf "$(C_GREEN)Build done for Arch=$(ARCH) OS=$(OS), at $(OUT_LIB)$(C_RESET)\n"

dirs:
	@mkdir -p $(OUT_DIR)
	@mkdir -p $(MAIN_BUILD_DIR)
	@mkdir -p $(BUILD_DIR)
	@mkdir -p $(BUILD_DIR)/asm $(BUILD_DIR)/asm/$(ARCH) $(BUILD_DIR)/asm/$(ARCH)/$(OS)
	@mkdir -p $(BUILD_DIR)/arch $(BUILD_DIR)/arch/$(ARCH)

ifneq ($(OS),freestanding)
$(FREESTANDING_LIB):
	@$(MAKE) --no-print-directory \
		OS=freestanding \
		EXTRA="$(EXTRA) -D__FREESTANDING" \
		OUT_LIB_EXTENSION=a \
		STATIC=1 \
		all
endif

$(OUT_PSRT): $(SRCS_PSRT)
	@printf "$(C_YELLOW)==> Assembling $< -> $@$(C_RESET)\n"
	@$(CC) $(CFLAGS) -c $< -o $@
	@printf "$(C_GREEN)==> Assembled $@$(C_RESET)\n"

ifeq ($(STATIC),1)
$(OUT_LIB): $(OBJS) $(ARCH_OBJS) $(OBJS_ASM)
	@printf "$(C_YELLOW)==> Archiving $(OUT_LIB)$(C_RESET)\n"
	@$(AR) rcs $@ $^
	@printf "$(C_GREEN)==> Archived $(OUT_LIB)$(C_RESET)\n"
else
$(OUT_LIB): $(OBJS) $(ARCH_OBJS) $(OBJS_ASM)
	@printf "$(C_YELLOW)==> Linking $(OUT_LIB)$(C_RESET)\n"
	@$(CC) $(LDFLAGS) $^ -o $@ $(LDENDFLAGS)
	@printf "$(C_GREEN)==> Linked $(OUT_LIB)$(C_RESET)\n"
endif

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@printf "$(C_YELLOW)==> Compiling $< -> $@$(C_RESET)\n"
	@$(CC) $(CFLAGS) -c $< -o $@
	@printf "$(C_GREEN)==> Compiled $@$(C_RESET)\n"

define ARCH_COMPILE_RULE
$(BUILD_DIR)/arch/$(ARCH)/$(notdir $(1:.c=.o)): $(1)
	@printf "$(C_YELLOW)==> Compiling $$< -> $$@$(C_RESET)\n"
	@$(CC) $(CFLAGS) -c $$< -o $$@
	@printf "$(C_GREEN)==> Compiled $$@$(C_RESET)\n"
endef
$(foreach src,$(ARCH_SRCS),$(eval $(call ARCH_COMPILE_RULE,$(src))))

$(BUILD_DIR)/asm/$(ARCH)/$(OS)/%.o: $(SRC_DIR)/asm/$(ARCH)/$(OS)/%.S
	@printf "$(C_YELLOW)==> Assembling $< -> $@$(C_RESET)\n"
	@$(CC) $(CFLAGS) -c $< -o $@
	@printf "$(C_GREEN)==> Assembled $@$(C_RESET)\n"

build_win:
	@printf "$(C_YELLOW) :: Building Windows DLL (MinGW)$(C_RESET)\n"
	@$(MAKE) --no-print-directory \
		CC=x86_64-w64-mingw32-gcc \
		OS=windows \
		OUT_LIB_PREFIX="" \
		OUT_LIB_EXTENSION="dll" \
		LDFLAGS="-nostartfiles -nostdlib -ffreestanding -shared -Wl,--entry,0 -Wl,--out-implib,$(BIN_DIR)/windows/$(ARCH)/lib$(NAME).dll.a" \
		LDENDFLAGS="-lkernel32" \
		all
	@printf "$(C_GREEN) :: Builded Windows DLL$(C_RESET)\n"

clean:
	@printf "$(C_YELLOW)Cleaning build artifacts$(C_RESET)\n"
	@rm -rf $(MAIN_BUILD_DIR) $(BIN_DIR)
	@printf "$(C_GREEN)Clean Complete$(C_RESET)\n"

help:
	@echo ""
	@echo "Usage:"
	@echo "  make [target] [BUILD=debug|release]"
	@echo ""
	@echo "Targets:"
	@echo "  all         Build shared library (default)"
	@echo "  build_win   Build Windows DLL using MinGW"
	@echo "  clean       Remove build and bin directories"
	@echo "  help        Show this help message"
	@echo ""
	@echo "Build types:"
	@echo "  BUILD=debug    Debug symbols, no optimizations (default)"
	@echo "  BUILD=release  Optimized, no debug symbols"
	@echo ""