ifndef QCONFIG
QCONFIG=qconfig.mk
endif
include $(QCONFIG)

include $(MKFILES_ROOT)/qmacros.mk

NAME=libiec61850

#where to install libiec61850:
#$(INSTALL_ROOT_$(OS)) is pointing to $QNX_TARGET
#by default, unless it was manually re-routed to
#a staging area by setting both INSTALL_ROOT_nto
#and USE_INSTALL_ROOT
LIBIEC61850_INSTALL_ROOT ?= $(INSTALL_ROOT_$(OS))

#A prefix path to use **on the target**. Default is /usr/local
PREFIX ?= /usr/local

#choose Release or Debug
CMAKE_BUILD_TYPE ?= Release

#build the upstream examples (they are the test programs, see README.md)
BUILD_EXAMPLES ?= ON

#override 'all' target to bypass the default QNX build system
ALL_DEPENDENCIES = libiec61850_all
.PHONY: libiec61850_all libiec61850_patch install check clean

CFLAGS += $(FLAGS)
LDFLAGS += -Wl,--build-id=md5

include $(MKFILES_ROOT)/qtargets.mk

CMAKE_FIND_ROOT_PATH := $(QNX_TARGET);$(QNX_TARGET)/$(CPUVARDIR);$(INSTALL_ROOT)/$(CPUVARDIR)
CMAKE_MODULE_PATH := $(QNX_TARGET)/$(CPUVARDIR)/$(PREFIX)/lib/cmake;$(INSTALL_ROOT)/$(CPUVARDIR)/$(PREFIX)/lib/cmake

CFLAGS += -I$(INSTALL_ROOT)/$(PREFIX)/include

#R-GOOSE, R-SMV and the SNTP client need mbedTLS, which this port does not build.
CMAKE_ARGS = -DCMAKE_TOOLCHAIN_FILE=$(PROJECT_ROOT)/qnx.nto.toolchain.cmake \
             -DCMAKE_SYSTEM_PROCESSOR=$(CPUVARDIR) \
             -DCPU=${CPU} \
             -DCMAKE_INSTALL_PREFIX=$(LIBIEC61850_INSTALL_ROOT)/$(CPUVARDIR)/$(PREFIX) \
             -DCMAKE_INSTALL_INCLUDEDIR=$(LIBIEC61850_INSTALL_ROOT)/$(PREFIX)/include \
             -DCMAKE_MODULE_PATH="$(CMAKE_MODULE_PATH)" \
             -DCMAKE_FIND_ROOT_PATH="$(CMAKE_FIND_ROOT_PATH)" \
             -DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) \
             -DEXTRA_CMAKE_C_FLAGS="$(CFLAGS)" \
             -DEXTRA_CMAKE_CXX_FLAGS="$(CFLAGS)" \
             -DEXTRA_CMAKE_LINKER_FLAGS="$(LDFLAGS)" \
             -DGCC_VER=${GCC_VER} \
             -DBUILD_TESTS=OFF \
             -DBUILD_EXAMPLES=$(BUILD_EXAMPLES) \
             -DCONFIG_IEC61850_R_GOOSE=OFF \
             -DCONFIG_IEC61850_R_SMV=OFF \
             -DCONFIG_IEC61850_SNTP_CLIENT=OFF

MAKE_ARGS ?= -j $(firstword $(JLEVEL) 4)

#The QNX patches in patches/ are applied to the upstream source in
#$(QNX_PROJECT_ROOT); a patch that is already applied is skipped.
PATCHES := $(sort $(wildcard $(PROJECT_ROOT)/patches/*.patch))

include $(MKFILES_ROOT)/qtargets.mk

ifndef NO_TARGET_OVERRIDE
libiec61850_patch:
	@for p in $(PATCHES); do \
	    if patch -p1 -R -s -f --dry-run -d $(QNX_PROJECT_ROOT) < $$p > /dev/null 2>&1; then \
	        echo "already applied: $$(basename $$p)"; \
	    else \
	        patch -p1 -N -d $(QNX_PROJECT_ROOT) < $$p || exit 1; \
	    fi; \
	done

libiec61850_all: libiec61850_patch
	@mkdir -p build
	cd build && cmake $(CMAKE_ARGS) $(QNX_PROJECT_ROOT)
	cd build && make all $(MAKE_ARGS) VERBOSE=1

install: libiec61850_all
	@cd build && make install $(MAKE_ARGS)

clean iclean spotless:
	rm -fr build

cuninstall uninstall:

endif
