cmake_minimum_required(VERSION 3.15)

get_filename_component(PROJECT_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CPACK_OUTPUT_CONFIG_FILE "${CMAKE_CURRENT_BINARY_DIR}/test-cpack.cmake")
set(CPACK_SOURCE_OUTPUT_CONFIG_FILE "${CMAKE_CURRENT_BINARY_DIR}/test-cpack-source.cmake")

function(check_package_version tag base version release)
  set(CPACK_PACKAGE_VERSION "${tag}")
  set(PROJECT_VERSION "${base}")
  include("${PROJECT_SOURCE_DIR}/CPackConfig.txt")

  foreach(format DEBIAN RPM)
    set(actual_version "${CPACK_${format}_PACKAGE_VERSION}")
    set(actual_release "${CPACK_${format}_PACKAGE_RELEASE}")
    if(NOT actual_version STREQUAL version OR NOT actual_release STREQUAL release)
      message(SEND_ERROR "${tag}: ${format} expected version '${version}', release '${release}', "
                         "got '${actual_version}', '${actual_release}'")
    endif()
  endforeach()
endfunction()

check_package_version(v6.0.0-Beta0 6.0.0 6.0.0 2~beta0)
check_package_version(6.0.0-Beta1 6.0.0 6.0.0 2~beta1)
check_package_version(6.0.0-RC1 6.0.0 6.0.0 2~rc1)
check_package_version(6.0.0 6.0.0 6.0.0 2)
check_package_version(6.0.1-Alpha1 6.0.1 6.0.1~alpha1 "")
check_package_version(6.0.1 6.0.1 6.0.1 "")

set(CPACK_DEBIAN_PACKAGE_RELEASE 7)
set(CPACK_RPM_PACKAGE_RELEASE 7)
check_package_version(6.0.0 6.0.0 6.0.0 7)

function(check_package_architecture processor deb_arch)
  set(CMAKE_SYSTEM_PROCESSOR "${processor}")
  set(PROJECT_VERSION "6.0.0")
  set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
  include("${PROJECT_SOURCE_DIR}/CPackConfig.txt")

  if(NOT CPACK_DEBIAN_PACKAGE_ARCHITECTURE STREQUAL deb_arch OR
     NOT CPACK_RPM_PACKAGE_ARCHITECTURE STREQUAL processor)
    message(SEND_ERROR "${processor}: got DEB ${CPACK_DEBIAN_PACKAGE_ARCHITECTURE}, "
                       "RPM ${CPACK_RPM_PACKAGE_ARCHITECTURE}")
  endif()
endfunction()

check_package_architecture(aarch64 arm64)
check_package_architecture(x86_64 amd64)
check_package_architecture(i686 i386)
