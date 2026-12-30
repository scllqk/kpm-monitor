# kpm-monitor KPM — 裸 Makefile（aarch64-none-elf，无 cmake）
# 本机交叉链自行注入：make TARGET_COMPILE=aarch64-none-elf-
TARGET_COMPILE ?= aarch64-none-elf-
KP_DIR ?= ./KernelPatch

CC = $(TARGET_COMPILE)gcc

KPM_CFLAGS := -O2 -ffreestanding -fno-builtin
KPM_CFLAGS += -fno-stack-protector -fno-pic -fno-PIE
KPM_CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables
KPM_CFLAGS += -mgeneral-regs-only -mno-outline-atomics

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir)) -I./src/include

TARGET := kpm-monitor.kpm
SRCS := ./src/main.c ./src/watch.c ./src/ring.c ./src/filter.c
OBJS := $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) -r -o $@ $^
	find . -name '*.o' -exec rm -f {} +

%.o: %.c
	$(CC) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

.PHONY: all clean
clean:
	rm -f *.kpm
	find . -name '*.o' -exec rm -f {} +