#pragma once

#include <QByteArrayView>
#include <QString>
#include <QtGlobal>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <functional>
#include <limits>
#include <new>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(Q_OS_WIN)
#  include <windows.h>
#elif defined(__GLIBC__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#  include <strings.h> // explicit_bzero
#endif

namespace security {

/// Кроссплатформенное гарантированное затирание памяти
inline void secureWipe(void* ptr, std::size_t size) noexcept {
    if (!ptr || size == 0) {
        return;
    }
#if defined(Q_OS_WIN)
    SecureZeroMemory(ptr, size);
#elif defined(__GLIBC__) || defined(__OpenBSD__) || defined(__FreeBSD__)
    explicit_bzero(ptr, size);
#elif defined(__STDC_LIB_EXT1__)
    memset_s(ptr, size, 0, size);
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (size--) {
        *p++ = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

/// Кастомный аллокатор с поддержкой over-aligned типов и гарантированным затиранием при освобождении
template <typename T>
struct ZeroingAllocator {
    using value_type = T;

    ZeroingAllocator() noexcept = default;
    template <typename U>
    constexpr ZeroingAllocator(const ZeroingAllocator<U>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_array_new_length();
        }
        const std::size_t bytes = n * sizeof(T);
        if constexpr (alignof(T) > __STDCPP_DEFAULT_NEW_ALIGNMENT__) {
            return static_cast<T*>(::operator new(bytes, std::align_val_t{alignof(T)}));
        } else {
            return static_cast<T*>(::operator new(bytes));
        }
    }

    void deallocate(T* p, std::size_t n) noexcept {
        if (!p) {
            return;
        }
        const std::size_t bytes = n * sizeof(T);
        secureWipe(p, bytes);
        if constexpr (alignof(T) > __STDCPP_DEFAULT_NEW_ALIGNMENT__) {
            ::operator delete(p, std::align_val_t{alignof(T)});
        } else {
            ::operator delete(p);
        }
    }

    template <typename U>
    bool operator==(const ZeroingAllocator<U>&) const noexcept { return true; }
};

/// Безопасный контейнер для паролей, ключей и токенов в Qt 6
class SecureByteArray {
public:
    using Byte = std::byte;
    static_assert(sizeof(Byte) == 1, "Byte must be 1 byte");

    using Storage = std::vector<Byte, ZeroingAllocator<Byte>>;

    SecureByteArray() noexcept = default;

    explicit SecureByteArray(std::size_t reserveBytes) {
        m_data.reserve(reserveBytes);
    }

    explicit SecureByteArray(QByteArrayView view) {
        append(view);
    }

    SecureByteArray(const SecureByteArray&) = delete;
    SecureByteArray& operator=(const SecureByteArray&) = delete;

    SecureByteArray(SecureByteArray&& other) noexcept = default;
    SecureByteArray& operator=(SecureByteArray&& other) noexcept {
        if (this != &other) {
            wipeAndClear();
            m_data = std::move(other.m_data);
        }
        return *this;
    }

    ~SecureByteArray() {
        wipeAndClear();
    }

    [[nodiscard]] static SecureByteArray takeFrom(QByteArray& source) {
        SecureByteArray result;
        if (!source.isEmpty()) {
            result.append(QByteArrayView(source));
            if (source.isDetached()) {
                secureWipe(source.data(), static_cast<std::size_t>(source.size()));
            }
        }
        source.clear();
        source.squeeze();
        return result;
    }

    [[nodiscard]] static SecureByteArray takeFrom(QString& source) {
        QByteArray utf8 = source.toUtf8();
        if (source.isDetached() && !source.isEmpty()) {
            secureWipe(source.data(), static_cast<std::size_t>(source.size()) * sizeof(QChar));
        }
        source.clear();
        source.squeeze();
        return takeFrom(utf8);
    }

    void append(QByteArrayView view) {
        if (view.isEmpty()) {
            return;
        }
        append(std::span<const Byte>(
            reinterpret_cast<const Byte*>(view.data()),
            static_cast<std::size_t>(view.size())
        ));
    }

    void append(std::span<const Byte> bytes) {
        if (bytes.empty()) {
            return;
        }

        // Защита от self-append и перекрытия диапазонов (алиасинга) при возможной реаллокации
        if (overlapsWithInternalBuffer(bytes.data(), bytes.size())) {
            SecureByteArray temp;
            temp.m_data.reserve(bytes.size());
            temp.m_data.insert(temp.m_data.end(), bytes.begin(), bytes.end());
            m_data.insert(m_data.end(), temp.m_data.begin(), temp.m_data.end());
            return;
        }

        m_data.insert(m_data.end(), bytes.begin(), bytes.end());
    }

    /// Затирает весь выделенный буфер (capacity) и освобождает память
    void wipeAndClear() noexcept {
        if (m_data.capacity() > 0) {
            secureWipe(m_data.data(), m_data.capacity() * sizeof(Byte));
        }
        Storage{}.swap(m_data);
    }

    /// Затирает хвост [newSize, size) и только потом уменьшает размер.
    void truncate(std::size_t newSize) {
        if (newSize >= m_data.size()) {
            return;
        }
        secureWipe(m_data.data() + newSize, m_data.size() - newSize);
        m_data.resize(newSize);
    }

    /// Побайтовое сравнение с внешним представлением (без создания копии)
    [[nodiscard]] bool equals(QByteArrayView other) const noexcept {
        if (m_data.size() != static_cast<std::size_t>(other.size())) {
            return false;
        }
        return std::equal(m_data.begin(), m_data.end(),
                          reinterpret_cast<const Byte *>(other.data()));
    }

    [[nodiscard]] const char *constData() const noexcept {
        return m_data.empty() ? nullptr : reinterpret_cast<const char *>(m_data.data());
    }

    [[nodiscard]] std::size_t capacity() const noexcept { return m_data.capacity(); }

    [[nodiscard]] QByteArrayView view() const noexcept {
        return QByteArrayView(reinterpret_cast<const char*>(m_data.data()),
                              static_cast<qsizetype>(m_data.size()));
    }

    [[nodiscard]] std::span<const Byte> span() const noexcept {
        return m_data;
    }

    [[nodiscard]] std::span<Byte> writableSpan() noexcept {
        return m_data;
    }

    [[nodiscard]] bool isEmpty() const noexcept { return m_data.empty(); }
    [[nodiscard]] bool empty() const noexcept { return m_data.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return m_data.size(); }

private:
    /// Строгая проверка пересечения двух диапазонов памяти без UB через std::less
    [[nodiscard]] bool overlapsWithInternalBuffer(const void* ptr, std::size_t len) const noexcept {
        if (m_data.capacity() == 0 || !ptr || len == 0) {
            return false;
        }
        const auto* selfBegin = reinterpret_cast<const unsigned char*>(m_data.data());
        const auto* selfEnd   = selfBegin + (m_data.capacity() * sizeof(Byte));
        const auto* otherBegin = static_cast<const unsigned char*>(ptr);
        const auto* otherEnd   = otherBegin + len;

        std::less<const unsigned char*> less;
        return less(otherBegin, selfEnd) && less(selfBegin, otherEnd);
    }

    Storage m_data;
};

} // namespace security
