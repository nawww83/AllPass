cmake_minimum_required(VERSION 3.16)

# Версия приложения берётся из utils/constants.h (G_VERSION_LABEL) — единый
# источник. При выпуске новой версии достаточно поменять метку там.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/utils/constants.h" ALLPASS_CONSTANTS_H)
# Номер версии читается при конфигурации, поэтому CMake должен перезапускаться
# при изменении constants.h — иначе после выпуска останется старое VERSION.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             "${CMAKE_CURRENT_SOURCE_DIR}/utils/constants.h")
string(REGEX MATCH "G_VERSION_LABEL[ \t]*=[ \t]*\"#v([0-9]+)\\.([0-9]+)\""
       ALLPASS_VERSION_MATCH "${ALLPASS_CONSTANTS_H}")
if(NOT ALLPASS_VERSION_MATCH)
    message(FATAL_ERROR "Не удалось прочитать G_VERSION_LABEL из utils/constants.h")
endif()
set(ALLPASS_VERSION "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}")

project(AllPass VERSION ${ALLPASS_VERSION} LANGUAGES CXX)

# Windows.h без NOMINMAX определяет макросы min/max, из-за чего ломаются
# std::min/std::max и std::numeric_limits<T>::max() в utils/.
if(WIN32)
    add_compile_definitions(NOMINMAX)
endif()

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- Секция высокопроизводительных оптимизаций и крипто-безопасности ОС ---
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    if(NOT ANDROID AND NOT IOS)
        if(MSVC)
            # Оптимизации и защита для компилятора Microsoft (MSVC).
            # /Ox несовместим с /RTC1 из Debug-конфигурации, поэтому в
            # multi-config генераторах оптимизации включаем только вне Debug.
            add_compile_options(
                "$<$<NOT:$<CONFIG:Debug>>:/Ox>"
                "$<$<NOT:$<CONFIG:Debug>>:/arch:AVX2>"
                "$<$<NOT:$<CONFIG:Debug>>:/Oi>"
                "$<$<NOT:$<CONFIG:Debug>>:/Ot>"
                "$<$<NOT:$<CONFIG:Debug>>:/GL>"
                "/GS"
                "$<$<NOT:$<CONFIG:Debug>>:/controlflowguard>")
            add_link_options(
                "$<$<NOT:$<CONFIG:Debug>>:/LTCG>"
                "/DYNAMICBASE" "/NXCOMPAT" "/HIGHENTROPYVA")
        else()
            # Оптимизации и защита для GCC / Clang / MinGW
            add_compile_options("-O3")
            add_compile_options("-mssse3" "-msse4.1") # Поддержка SSE для SIMD в LFSR

            # 🛡️ Усиление безопасности стека и бинарного файла (Крипто-гигиена ОС)
            add_compile_options("-fstack-protector-strong") # Защита стека от переполнения (Stack Canaries)
            add_compile_options("-D_FORTIFY_SOURCE=2")      # Контроль безопасного использования функций работы с памятью
            add_compile_options("-fPIE")                    # Позиционно-независимый исполняемый код для ASLR

            if(NOT WIN32)
                # Флаги строгой линковки только для нативного Linux
                set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie -Wl,-z,relro -Wl,-z,now")
            endif()

            # Проверка и включение -march=native
            include(CheckCXXCompilerFlag)
            check_cxx_compiler_flag("-march=native" HAS_MARCH_NATIVE)
            if(HAS_MARCH_NATIVE)
                add_compile_options("-march=native")
            endif()

            # Включаем LTO (Link Time Optimization) для инлайнинга крипто-функций через файлы
            check_cxx_compiler_flag("-flto=auto" HAS_FLTO_AUTO)
            check_cxx_compiler_flag("-flto" HAS_FLTO)
            if(HAS_FLTO_AUTO)
                # Параллельная сборка LTRANS (через jobserver/make -j) вместо последовательной
                add_compile_options("-flto=auto")
                set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -flto=auto")
            elseif(HAS_FLTO)
                add_compile_options("-flto")
                set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -flto")
            endif()
        endif()
    endif()
else()
    # В режиме отладки (Debug) также добавляем базовую защиту стека от случайных сбоев
    if(NOT MSVC AND NOT ANDROID AND NOT IOS)
        add_compile_options("-fstack-protector-strong")
    endif()
endif()
# --------------------------------------------------------------------------

find_package(Qt6 COMPONENTS Widgets Network Concurrent QUIET)
if (NOT Qt6_FOUND)
    find_package(Qt5 5.15 REQUIRED COMPONENTS Widgets Network Concurrent)
    set(QT_VERSION_MAJOR 5)
    set(QT_VERSION ${Qt5_VERSION})
else()
    set(QT_VERSION_MAJOR 6)
    set(QT_VERSION ${Qt6_VERSION})
endif()

set(APP_DIR AppCore)
set(UTILS_DIR utils)
set(LFSR_DIR ${UTILS_DIR}/lfsr)

INCLUDE_DIRECTORIES(${APP_DIR} ${UTILS_DIR} ${LFSR_DIR} images)

set(COMMON_SRC
    ${APP_DIR}/main.cpp
    ${APP_DIR}/widget.cpp
    ${APP_DIR}/worker.cpp
    ${APP_DIR}/passitemdelegate.cpp
    ${APP_DIR}/storagemanager.cpp
    ${APP_DIR}/usbstorages.cpp
    ${APP_DIR}/crypto_table_item.cpp
    ${APP_DIR}/crypto_table_item.h
    ${APP_DIR}/widget.ui
    ${APP_DIR}/images.qrc
    ${APP_DIR}/widget.h
    ${APP_DIR}/passitemdelegate.h
    ${APP_DIR}/worker.h
    ${APP_DIR}/storagemanager.h
    ${APP_DIR}/usbstorages.h
    ${UTILS_DIR}/constants.h
    ${UTILS_DIR}/key.h
    ${UTILS_DIR}/stream_cipher.h
    ${UTILS_DIR}/utils.h
    ${UTILS_DIR}/utils_global.h
    ${UTILS_DIR}/version.h
    ${UTILS_DIR}/secure_buffer.h
    ${UTILS_DIR}/global_data.h
    ${LFSR_DIR}/lfsr.h
    ${LFSR_DIR}/lfsr_hash.h
    ${LFSR_DIR}/lfsr_v4.h
    ${LFSR_DIR}/lfsr_hash_v4.h
    ${LFSR_DIR}/lfsr_compat.h
)

set(PROJECT_SOURCES
    ${COMMON_SRC}
)

set(app_icon_resource_windows "${CMAKE_CURRENT_SOURCE_DIR}/${APP_DIR}/app.rc")

# .rc — ресурс Windows. На Linux/macOS его подключать не нужно (а на некоторых
# сборках CMake ещё и не знает, чем его компилировать).
set(APP_ICON_RC "")
if(WIN32)
    set(APP_ICON_RC "${app_icon_resource_windows}")
endif()

if(${QT_VERSION_MAJOR} GREATER_EQUAL 6)
    qt_add_executable(AllPass
        MANUAL_FINALIZATION
        ${PROJECT_SOURCES}
        ${APP_ICON_RC}
        AppCore/usbstorages.h AppCore/usbstorages.cpp
        utils/collatz_cipher.h

    )
# Define target properties for Android with Qt 6 as:
#    set_property(TARGET AllPass APPEND PROPERTY QT_ANDROID_PACKAGE_SOURCE_DIR
#                 ${CMAKE_CURRENT_SOURCE_DIR}/android)
# For more information, see https://doc.qt.io/qt-6/qt-add-executable.html#target-creation
else()
    if(ANDROID)
        add_library(AllPass SHARED
            ${PROJECT_SOURCES}
        )
# Define properties for Android with Qt 5 after find_package() calls as:
#    set(ANDROID_PACKAGE_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/android")
    else()
        add_executable(AllPass
            ${PROJECT_SOURCES}
            utils/global_data.h
            utils/utils_global.h
            AppCore/crypto_table_item.h
            AppCore/crypto_table_item.cpp
        )
    endif()
endif()

# Версия приложения и метки формата хранилища задаются в utils/constants.h
# (G_VERSION_LABEL); project(... VERSION ...) выше читается оттуда автоматически.

target_link_libraries(AllPass PRIVATE
    Qt${QT_VERSION_MAJOR}::Widgets
    Qt${QT_VERSION_MAJOR}::Network
    Qt${QT_VERSION_MAJOR}::Concurrent
)

# Qt for iOS sets MACOSX_BUNDLE_GUI_IDENTIFIER automatically since Qt 6.1.
# If you are developing for iOS or macOS you should consider setting an
# explicit, fixed bundle identifier manually though.
if(Qt${QT_VERSION_MAJOR}_VERSION VERSION_LESS "6.1.0")
    set(BUNDLE_ID_OPTION MACOSX_BUNDLE_GUI_IDENTIFIER com.example.AllPass)
endif()

set_target_properties(AllPass PROPERTIES
    ${BUNDLE_ID_OPTION}
    MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
    MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
    MACOSX_BUNDLE TRUE
    WIN32_EXECUTABLE TRUE
)

# Специфичные настройки линковки для Windows (требуются для WMI/COM)
if(WIN32)
    target_link_libraries(AllPass PRIVATE
        wbemuuid
        ole32
        oleaut32
    )
endif()

# Индикатор активной раскладки в диалоге мастер-фразы на X11 (Linux).
# Без libX11 приложение собирается и работает как раньше, просто без индикатора.
if(UNIX AND NOT APPLE AND NOT ANDROID)
    find_package(X11 QUIET)
    if(X11_FOUND)
        target_link_libraries(AllPass PRIVATE X11::X11)
        target_compile_definitions(AllPass PRIVATE ALLPASS_HAVE_X11)
    endif()
endif()

# Исправление сборки в режиме Debug для GCC/Clang/MinGW
if(NOT MSVC AND NOT ANDROID AND NOT IOS)
    target_compile_options(AllPass PRIVATE "-mssse3" "-msse4.1")
endif()

include(GNUInstallDirs)
install(TARGETS AllPass
    BUNDLE DESTINATION .
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# --- Иконка и .desktop для Linux -------------------------------------------
# На Windows иконка лежит в ресурсе exe, а на Linux панель задач, док и меню
# приложений берут её из hicolor-темы (плюс .desktop, по которому Wayland
# сопоставляет окно с приложением).
if(UNIX AND NOT APPLE AND NOT ANDROID)
    set(APPICON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/${APP_DIR}/images/appicon")

    install(FILES packaging/linux/allpass.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)

    install(FILES ${APPICON_DIR}/allpass.svg
        DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
        RENAME allpass.svg)

    foreach(icon_size 16 24 32 48 64 96 128 256)
        install(FILES ${APPICON_DIR}/allpass_${icon_size}.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${icon_size}x${icon_size}/apps
            RENAME allpass.png)
    endforeach()
endif()

if(QT_VERSION_MAJOR EQUAL 6)
    qt_finalize_executable(AllPass)
endif()

# --- Тесты ------------------------------------------------------------------
# Собираются вместе с приложением по умолчанию; в релиз можно отключить
# через -DALLPASS_BUILD_TESTS=OFF. Запуск: ctest --test-dir <build> --output-on-failure
option(ALLPASS_BUILD_TESTS "Собирать smoke-тесты AllPass" ON)
if(ALLPASS_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
