#ifndef GLOBAL_DATA_H
#define GLOBAL_DATA_H

#include <QMutex>
#include <QMutexLocker>
#include <QVector>
#include "constants.h"
#include "key.h"
#include "lfsr_compat.h"
#include "secure_buffer.h"
#include "stream_cipher.h"
#include "worker.h"
#include <array>
#include <chrono>
#include <vector>

struct PasswordBuffer
{
    using Pool = std::vector<lfsr8::u64, security::ZeroingAllocator<lfsr8::u64>>;

    Pool mPasswords;
    mutable QMutex mMutex;

    ~PasswordBuffer()
    {
        // Пул неиспользованных паролей — это готовая энтропия для генератора.
        // ZeroingAllocator затирает весь выделенный блок при освобождении,
        // включая capacity(), а не только текущий size().
        QMutexLocker locker(&mMutex);
        Pool{}.swap(mPasswords);
    }
};

struct PinCode
{
    std::array<int, constants::pin_code_len> mPinCode;

    PinCode() { mPinCode.fill(-1); }

    // Копии PIN-кода не должны доживать до освобождения стека незатёртыми.
    ~PinCode() { clear(); }

    PinCode(const PinCode &other) = default;
    PinCode &operator=(const PinCode &other) = default;
    PinCode(PinCode &&other) = default;
    PinCode &operator=(PinCode &&other) = default;

    void clear()
    {
        utils::erase_raw_bytes(reinterpret_cast<uint8_t *>(mPinCode.data()), sizeof(mPinCode));
        mPinCode.fill(-1);
    }

    int length() const
    {
        int len = 0;
        for (auto el : mPinCode) {
            len += (el >= 0 && el < 10);
        }
        return len;
    }

    void to_numeric_bytes(QByteArray &output) const
    {
        output.resize(constants::pin_code_len);
        for (int i = 0; i < constants::pin_code_len; ++i) {
            if (mPinCode.at(i) >= 0 && mPinCode.at(i) <= 9) {
                output[i] = static_cast<char>('0' + mPinCode.at(i));
            } else {
                output[i] = '0'; // Дефолтное значение, если ячейка пуста
            }
        }
    }

    /// PIN в виде ASCII-цифр в защищённом контейнере.
    /// Промежуточный массив на стеке затирается сразу после копирования.
    security::SecureByteArray to_secure_bytes() const
    {
        std::array<char, constants::pin_code_len> raw{};
        for (int i = 0; i < constants::pin_code_len; ++i) {
            raw[i] = (mPinCode.at(i) >= 0 && mPinCode.at(i) <= 9) ? static_cast<char>('0' + mPinCode.at(i))
                                                                  : '0'; // Дефолтное значение, если ячейка пуста
        }
        security::SecureByteArray output(QByteArrayView(raw.data(), static_cast<qsizetype>(raw.size())));
        utils::erase_raw_bytes(raw.data(), raw.size());
        return output;
    }
};

namespace password {
inline std::shared_ptr<lfsr_rng::Generators> pass_gen;
inline lfsr_hash::gens hash_gen;
inline lfsr_hash_v3::gens hash_gen_v3;
Q_GLOBAL_STATIC(Worker, worker);
Q_GLOBAL_STATIC(key::Key, key);
Q_GLOBAL_STATIC(PasswordBuffer, pswd_buff);

inline QByteArray global_session_salt; // Сеансовая соль (32 байта)
inline QByteArray hashed_pin_verify;   // Хэш для проверки введенного пина в check_pin
inline QByteArray encrypted_raw_pin;   // Сам ПИН-код, зашифрованный сеансовой солью

// Переменные для резервного копирования (бэкапа):
inline QByteArray old_hashed_pin_verify;
inline QByteArray old_encrypted_raw_pin;

// Защита от подбора PIN: число неудачных проверок и момент снятия блокировки.
inline int pin_failed_attempts = 0;
inline std::chrono::steady_clock::time_point pin_locked_until{};

} // namespace password

#endif // GLOBAL_DATA_H
