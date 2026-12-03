cmake_minimum_required(VERSION 3.10)
project(embedded_security C)

# 호스트(GCC/Clang)에서 빌드하고 시험한다. MCU 에 올리기 전에 이 시험이 먼저 통과해야 한다.
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ECU_SANITIZE "AddressSanitizer + UndefinedBehaviorSanitizer 로 빌드" OFF)
option(ECU_WERROR "경고를 오류로" ON)

set(WARN -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wcast-qual -Wformat=2)
if(ECU_WERROR)
  list(APPEND WARN -Werror)
endif()

add_library(ecu_core STATIC
  src/sha256_hmac.c src/frame_validator.c src/ecu_safety.c src/sensor_guard.c src/event_log.c)
target_include_directories(ecu_core PUBLIC include)
target_compile_options(ecu_core PRIVATE ${WARN})

if(ECU_SANITIZE)
  target_compile_options(ecu_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
  target_link_options(ecu_core PUBLIC -fsanitize=address,undefined)
endif()

enable_testing()
foreach(t test_hmac test_frame_validator test_ecu_safety test_sensor_guard test_event_log)
  add_executable(${t} tests/${t}.c)
  target_link_libraries(${t} PRIVATE ecu_core)
  target_compile_options(${t} PRIVATE ${WARN})
  add_test(NAME ${t} COMMAND ${t})
endforeach()

# 공통 벡터 대조용 실행기 (verification/ 의 Python 하네스가 부른다)
add_executable(ecu_runner tools/ecu_runner.c)
target_link_libraries(ecu_runner PRIVATE ecu_core)
target_compile_options(ecu_runner PRIVATE ${WARN})
