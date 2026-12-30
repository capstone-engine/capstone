# Makefile for Cstool of Capstone Disassembly Engine

include ../config.mk
include ../functions.mk

.PHONY: clean all

LIBNAME = capstone

CSTOOL_ARCHS := $(sort $(CAPSTONE_ARCHS))
ARCH_DEFS := $(shell echo $(CSTOOL_ARCHS) | tr '[:lower:]' '[:upper:]')

CFLAGS += -I../include -I.
CFLAGS += $(addprefix -DCAPSTONE_HAS_,$(ARCH_DEFS))
CFLAGS += -std=gnu99
LDFLAGS += -O3 -Wall -L.. -l$(LIBNAME)

TARGET = cstool
SOURCES := cstool.c getopt.c $(CSTOOL_ARCHS:%=cstool_%.c)
OBJECTS := $(SOURCES:.c=.o)

LIBCAPSTONE = libcapstone.a

IS_CYGWIN := $(shell $(CC) -dumpmachine 2>/dev/null | grep -i cygwin | wc -l)
ifeq ($(IS_CYGWIN),1)
LIBCAPSTONE = capstone.lib
else
IS_MINGW := $(shell $(CC) --version 2>/dev/null | grep -i "\(mingw\|MSYS\)" | wc -l)
ifeq ($(IS_MINGW),1)
LIBCAPSTONE = capstone.lib
endif
endif

all: $(TARGET)

$(TARGET): ../$(LIBCAPSTONE) $(OBJECTS)
ifeq ($(V), 0)
	$(call log,LINK,$@)
	@${CC} $(OBJECTS) $(LDFLAGS) -o $@
else
	${CC} $(OBJECTS) $(LDFLAGS) -o $@
endif

clean:
	${RM} -rf *.o $(TARGET)
	${RM} -f *.d

%.o: %.c
ifeq ($(V), 0)
	$(call log,CC,$@)
	@${CC} $(CFLAGS) -c $< -o $@
else
	${CC} $(CFLAGS) -c $< -o $@
endif
