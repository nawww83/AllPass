# Smoke-тест безопасности: контракты SecureByteArray, PIN-сессии,
# мастер-фразы, хэшей и правил версий. Запускается через ctest.

add_executable(allpass_security_smoke
    security_smoke.cpp
    ${CMAKE_SOURCE_DIR}/AppCore/crypto_table_item.cpp
    ${CMAKE_SOURCE_DIR}/AppCore/passitemdelegate.cpp
)

target_include_directories(allpass_security_smoke PRIVATE
    ${CMAKE_SOURCE_DIR}/AppCore
    ${CMAKE_SOURCE_DIR}/utils
    ${CMAKE_SOURCE_DIR}/utils/lfsr
)

target_link_libraries(allpass_security_smoke PRIVATE
    Qt${QT_VERSION_MAJOR}::Widgets
)

# Тот же набор SIMD-флагов, что и у основного приложения (utils/lfsr/lfsr.h).
if(NOT MSVC AND NOT ANDROID AND NOT IOS)
    target_compile_options(allpass_security_smoke PRIVATE "-mssse3" "-msse4.1")
endif()

add_test(NAME allpass_security_smoke COMMAND allpass_security_smoke)
set_tests_properties(allpass_security_smoke PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
)
