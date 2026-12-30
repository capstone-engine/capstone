cmake_minimum_required(VERSION 3.15)

set(EXAMPLE_SOURCES
    basic.c
)

if(CAPSTONE_ARM_SUPPORT)
    list(APPEND EXAMPLE_SOURCES
        iter.c
        v6_illegal_insn.c
    )
endif()

if(CAPSTONE_X86_SUPPORT)
    list(APPEND EXAMPLE_SOURCES
        skipdata.c
        custom_mnemonic.c
        custom_mem.c
    )
endif()

if(CAPSTONE_AARCH64_SUPPORT)
    list(APPEND EXAMPLE_SOURCES
        v6_arch_registration.c
    )
endif()

if(CAPSTONE_XTENSA_SUPPORT)
    list(APPEND EXAMPLE_SOURCES
        v6_xtensa_litbase.c
    )
endif()

list(APPEND EXAMPLE_SOURCES
    v6_syntax_and_detail_order.c
)

if(NOT CAPSTONE_BUILD_DIET)
    if(CAPSTONE_AARCH64_SUPPORT)
        list(APPEND EXAMPLE_SOURCES
            details.c
            arch_aarch64.c
        )
    endif()
    if(CAPSTONE_X86_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_x86.c)
    endif()
    if(CAPSTONE_ARM_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_arm.c)
    endif()
    if(CAPSTONE_MIPS_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_mips.c)
    endif()
    if(CAPSTONE_PPC_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_ppc.c)
    endif()
    if(CAPSTONE_RISCV_SUPPORT)
        list(APPEND EXAMPLE_SOURCES
            v6_riscv_syntax_detail.c
            arch_riscv.c
        )
    endif()
    if(CAPSTONE_LOONGARCH_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_loongarch.c)
    endif()
    if(CAPSTONE_XTENSA_SUPPORT)
        list(APPEND EXAMPLE_SOURCES arch_xtensa.c)
    endif()

    list(APPEND EXAMPLE_SOURCES
        v6_instruction_alias.c
        v6_insn_formats.c
    )
endif()

foreach(ESRC ${EXAMPLE_SOURCES})
    string(REGEX REPLACE "\\.c$" "" EBIN ${ESRC})
    set(ETARGET "example_${EBIN}")
    add_executable(${ETARGET} "${CMAKE_CURRENT_SOURCE_DIR}/${ESRC}")
    target_link_libraries(${ETARGET} PRIVATE capstone)
    add_test(NAME "${ETARGET}" COMMAND $<TARGET_FILE:${ETARGET}>)
endforeach()
