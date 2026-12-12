#ifndef UTILS_GLOBAL_H
#define UTILS_GLOBAL_H

#include <QCryptographicHash>
#include <QRandomGenerator>

#include "collatz_cipher.h"
#include "constants.h"
#include "global_data.h"
#include "utils.h"

namespace utils_global {

using namespace utils;

/// Известна ли метка версии (иначе хвост файла повреждён/не распознан).
/// v4.00 и v4.01 — один и тот же формат, отличаются только версией ПО.
inline bool is_known_version_label(const QString &label)
{
    return label == QStringLiteral("v3.00") || label == QStringLiteral("v3.01")
           || label == QStringLiteral("v3.02") || label == QStringLiteral("v4.00")
           || label == QStringLiteral("v4.01");
}

/// Режим хэширования по метке версии в хвосте файла.
/// v4.00 и v4.01 — один и тот же формат (разные версии ПО).
/// Неизвестная/пустая метка трактуется как актуальный формат.
inline HashMode hash_mode_from_label(const QString &label)
{
    if (label == QStringLiteral("v3.00") || label == QStringLiteral("v3.01"))
        return HashMode::V3Legacy;
    if (label == QStringLiteral("v3.02"))
        return HashMode::V3Fixed;
    return HashMode::V4;
}

/// Метка версии, соответствующая режиму хэширования.
inline QString version_label_for_mode(HashMode mode)
{
    switch (mode) {
    case HashMode::V3Legacy:
        return QStringLiteral("v3.01");
    case HashMode::V3Fixed:
        return QStringLiteral("v3.02");
    case HashMode::V4:
    default:
        return QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
    }
}

inline void set_global_pin(const PinCode &pin)
{
    using namespace password;

    // Инициализируем сеансовую соль, если она пустая
    if (global_session_salt.isEmpty()) {
        global_session_salt.resize(32);
        QRandomGenerator::securelySeeded().fillRange(reinterpret_cast<quint32 *>(
                                                         global_session_salt.data()),
                                                     global_session_salt.size() / sizeof(quint32));
    }

    // Создаем локальный QByteArray для ASCII-символов
    QByteArray rawPinBytes;
    pin.to_numeric_bytes(rawPinBytes); // Заполняем его символами '0'..'9'

    // Хэшируем для верификации
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    hasher.addData(rawPinBytes);
    hasher.addData(global_session_salt);
    hashed_pin_verify = hasher.result();

    // Шифруем тело ПИН-кода для хранения в RAM
    QString encryptedB64 = CollatzCipher256::encrypt(rawPinBytes, global_session_salt);
    encrypted_raw_pin = encryptedB64.toUtf8();

    // Теперь мы можем честно затереть эти буферы
    utils::erase_bytes(rawPinBytes);
    utils::erase_string(encryptedB64);
}

inline QByteArray get_global_pin_decrypted()
{
    using namespace password;
    if (encrypted_raw_pin.isEmpty() || global_session_salt.isEmpty()) {
        return QByteArray();
    }

    // Расшифровываем ПИН-код сеансовой солью на долю секунды
    QString encryptedB64 = QString::fromUtf8(encrypted_raw_pin);
    QByteArray decryptedPin = CollatzCipher256::decrypt(encryptedB64, global_session_salt);
    utils::erase_string(encryptedB64);

    // Возвращаем сырые байты (вызывающий код обязан очистить их после использования!)
    return decryptedPin;
}

inline void back_up_pin()
{
    using namespace password;

    // Проверяем, что ПИН-код был успешно инициализирован в сессии
    if (!hashed_pin_verify.isEmpty() && !encrypted_raw_pin.isEmpty()) {
        // Старый бэкап (если был) больше не нужен — затираем перед заменой.
        utils::erase_bytes(old_hashed_pin_verify);
        utils::erase_bytes(old_encrypted_raw_pin);
        old_hashed_pin_verify = hashed_pin_verify;
        old_encrypted_raw_pin = encrypted_raw_pin;
    }
}

inline void restore_pin()
{
    using namespace password;

    // Проверяем, что в бэкапе есть сохраненные данные
    if (!old_hashed_pin_verify.isEmpty() && !old_encrypted_raw_pin.isEmpty()) {
        // Текущий (новый) ПИН-код отменённой операции затираем.
        utils::erase_bytes(hashed_pin_verify);
        utils::erase_bytes(encrypted_raw_pin);
        hashed_pin_verify = old_hashed_pin_verify;
        encrypted_raw_pin = old_encrypted_raw_pin;
    }
}

/// Очистка сеансового PIN-состояния. Вызывается при штатном выходе.
inline void clear_pin_session()
{
    using namespace password;

    utils::erase_bytes(hashed_pin_verify);
    utils::erase_bytes(encrypted_raw_pin);
    utils::erase_bytes(old_hashed_pin_verify);
    utils::erase_bytes(old_encrypted_raw_pin);
    utils::erase_bytes(global_session_salt);
}

// Безопасная проверка введенного ПИН-кода на соответствие хэшу сессии
inline bool check_pin(const PinCode &pin)
{
    using namespace password;
    if (hashed_pin_verify.isEmpty() || global_session_salt.isEmpty())
        return false;

    // 1. Заполняем временный буфер символами
    QByteArray rawPinBytes;
    pin.to_numeric_bytes(rawPinBytes);

    // 2. Считаем хэш проверяемого ПИНа
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    hasher.addData(rawPinBytes);
    hasher.addData(global_session_salt);
    QByteArray calculated_hash = hasher.result();

    // 3. Сразу же уничтожаем открытые символы ПИНа в RAM
    utils::erase_bytes(rawPinBytes);

    // 4. Побайтовое constant-time сравнение хэшей...
    if (calculated_hash.size() != hashed_pin_verify.size()) {
        utils::erase_bytes(calculated_hash);
        return false;
    }
    int diff = 0;
    for (int i = 0; i < calculated_hash.size(); ++i) {
        diff |= (static_cast<uint8_t>(calculated_hash.at(i))
                 ^ static_cast<uint8_t>(hashed_pin_verify.at(i)));
    }
    utils::erase_bytes(calculated_hash);
    return diff == 0;
}

// Инициализация ключей
inline void fill_key_by_hash128(const lfsr_hash::u128 &hash)
{
    auto x = hash.first;
    auto y = hash.second;

    {
        using password::key;
        // Ключ — 8 слов по 16 бит: переносим хэш целиком, без обрезания до байта.
        key->set_key(static_cast<uint16_t>(x),       3);
        key->set_key(static_cast<uint16_t>(x >> 16), 2);
        key->set_key(static_cast<uint16_t>(x >> 32), 1);
        key->set_key(static_cast<uint16_t>(x >> 48), 0);

        key->set_key(static_cast<uint16_t>(y),       7);
        key->set_key(static_cast<uint16_t>(y >> 16), 6);
        key->set_key(static_cast<uint16_t>(y >> 32), 5);
        key->set_key(static_cast<uint16_t>(y >> 48), 4);
    }

    volatile uint64_t *px = &x;
    volatile uint64_t *py = &y;
    *px = 0;
    *py = 0;
}

inline void fill_buffer_from_pin(uint8_t (&buffer)[64])
{
    // 1. Обнуляем целевой буфер перед заполнением для безопасности
    std::memset(buffer, 0, sizeof(buffer));

    // 2. Безопасно расшифровываем оригинальный ПИН-код из сеансового хранилища
    QByteArray decryptedPinBytes = get_global_pin_decrypted();

    if (decryptedPinBytes.isEmpty()) {
        return; // Если ПИН не задан, выходим (буфер останется заполнен нулями)
    }

    // 3. Копируем ПИН-код в ваш массив (буфер)
    // Так как размер буфера 64 байта, а ПИН-код намного короче, используем безопасный размер
    std::size_t bytesToCopy = std::min(static_cast<std::size_t>(decryptedPinBytes.size()),
                                       sizeof(buffer));
    std::memcpy(buffer, decryptedPinBytes.constData(), bytesToCopy);

    // 4. Немедленно уничтожаем временную сырую копию ПИН-кода в оперативной памяти
    utils::erase_bytes(decryptedPinBytes);
}

inline lfsr_hash_v3::salt pin_to_salt_v3(const QByteArray &inputSalt)
{
    // 1. Инициализируем пустую структуру соли по умолчанию
    lfsr_hash_v3::salt result;
    std::memset(&result, 0, sizeof(result));

    // 2. Безопасно расшифровываем оригинальный ПИН-код из сеансового хранилища
    QByteArray decryptedPinBytes = get_global_pin_decrypted();
    if (decryptedPinBytes.isEmpty()) {
        return result;
    }

    // 3. Вычисляем хэш от ПИН-кода и переданной входной соли
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    hasher.addData(decryptedPinBytes);
    hasher.addData(inputSalt);
    QByteArray hashRes = hasher.result();

    // 4. Копируем результат хэширования в целевую структуру salt
    std::size_t bytesToCopy = std::min(static_cast<std::size_t>(hashRes.size()), sizeof(result));
    std::memcpy(&result, hashRes.constData(), bytesToCopy);

    // 5. Немедленно уничтожаем временную сырую копию ПИН-кода и хэша в RAM
    utils::erase_bytes(decryptedPinBytes);
    utils::erase_bytes(hashRes);

    return result;
}

inline lfsr_hash::salt pin_to_salt_v4(const QByteArray &inputSalt)
{
    // Та же производная, что и в v3, но показатель степени приводится к
    // инъективному виду: в v4 add_salt не нормализует q.
    lfsr_hash::salt result;
    std::memset(&result, 0, sizeof(result));

    QByteArray decryptedPinBytes = get_global_pin_decrypted();
    if (decryptedPinBytes.isEmpty()) {
        return lfsr_hash::normalize_salt(result);
    }

    QCryptographicHash hasher(QCryptographicHash::Sha256);
    hasher.addData(decryptedPinBytes);
    hasher.addData(inputSalt);
    QByteArray hashRes = hasher.result();

    std::size_t bytesToCopy = std::min(static_cast<std::size_t>(hashRes.size()), sizeof(result));
    std::memcpy(&result, hashRes.constData(), bytesToCopy);

    utils::erase_bytes(decryptedPinBytes);
    utils::erase_bytes(hashRes);

    return lfsr_hash::normalize_salt(result);
}

/// Связь типа генератора с его солью и режимом подготовки.
template <typename Gens>
struct gen_traits;

template <>
struct gen_traits<lfsr_hash::gens>
{
    using salt = lfsr_hash::salt;

    static salt pin_salt(const QByteArray &inputSalt)
    {
        return pin_to_salt_v4(inputSalt);
    }

    static salt normalize(salt s)
    {
        return lfsr_hash::normalize_salt(s);
    }

    static void prepare(lfsr_hash::gens &g, HashMode)
    {
        g.reset();
    }
};

template <>
struct gen_traits<lfsr_hash_v3::gens>
{
    using salt = lfsr_hash_v3::salt;

    static salt pin_salt(const QByteArray &inputSalt)
    {
        return pin_to_salt_v3(inputSalt);
    }

    static salt normalize(salt s)
    {
        // v3 сам поднимает q в fixed-режиме и сохраняет исходный в legacy.
        return s;
    }

    static void prepare(lfsr_hash_v3::gens &g, HashMode mode)
    {
        g.set_legacy(mode == HashMode::V3Legacy);
        g.reset();
    }
};

template <typename Gens>
inline std::pair<uint64_t, uint64_t> pin_to_hash_impl(const QByteArray &inner_salt, Gens &gen)
{
    using Tr = gen_traits<Gens>;
    constexpr size_t blockSize = 64;
    uint8_t b_[blockSize];
    fill_buffer_from_pin(b_);
    gen.add_salt(Tr::pin_salt(inner_salt));
    const auto hash = hash128(gen, std::as_bytes(std::span(b_)));
    utils::erase_raw_bytes(b_, blockSize);
    return {hash.first, hash.second};
}

inline lfsr_hash::u128 pin_to_hash(const QByteArray &inner_salt, HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4)
        return pin_to_hash_impl(inner_salt, password::hash_gen);
    return pin_to_hash_impl(inner_salt, password::hash_gen_v3);
}

/**
 * @brief XOR-свёртка хэшей блоков фиксированного размера.
 * @details Используется форматом хранилища (блоки по 128 байт) и проверкой
 * целостности. Режим хэширования выбирается меткой версии файла.
 */
template <typename Gens>
inline std::pair<uint64_t, uint64_t> hash_blocks_impl(QByteArray &bytes, Gens &gen,
                                                      size_t blockSize)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;

    std::pair<uint64_t, uint64_t> hash{0, 0};
    const auto bytesRead = bytes.size();
    const Salt original_size_salt
        = Tr::normalize(utils::get_salt<Salt>(bytesRead, blockSize));
    const size_t n = bytesRead / blockSize;
    const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(bytes.constData()),
                                       bytes.size());

    gen.add_salt(original_size_salt);
    for (size_t i = 0; i < n; ++i) {
        auto chunk = bytes_span.subspan(i * blockSize, blockSize);
        auto inner_hash = hash128(gen, chunk);
        hash.first ^= inner_hash.first;
        hash.second ^= inner_hash.second;
    }
    return hash;
}

inline lfsr_hash::u128 hash_blocks(QByteArray &bytes, size_t blockSize,
                                   HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return hash_blocks_impl(bytes, password::hash_gen, blockSize);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return hash_blocks_impl(bytes, password::hash_gen_v3, blockSize);
}

template <typename Gens>
inline std::pair<uint64_t, uint64_t> gen_hash_for_pass_gen_impl(const QByteArray &textBytes,
                                                               uint seed, Gens &gen)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;

    // Передаем сырые байты напрямую вместо text.toUtf8()
    auto hash = pin_to_hash_impl(textBytes, gen);
    constexpr size_t blockSize = 64;
    {
        const int old_size = textBytes.size();
        const int size_with_seed = old_size + static_cast<int>(sizeof(uint));

        const int res = (size_with_seed + 1) % blockSize;
        const int padding_needed = 1 + (res != 0 ? blockSize - res : 0);
        const int final_size = size_with_seed + padding_needed;

        QByteArray bytes;
        bytes.fill('\0', final_size);
        std::memcpy(bytes.data(), textBytes.constData(), old_size);

        // Вшиваем сид сразу по нужному смещению
        char *data_ptr = bytes.data() + old_size;
        for (size_t i = 0; i < sizeof(uint); ++i) {
            data_ptr[i] = static_cast<char>(seed & 0xFF);
            seed >>= 8;
        }

        bytes[size_with_seed] = static_cast<char>(0x80);

        const auto bytesRead = bytes.size();
        {
            const Salt original_size_salt
                = Tr::normalize(utils::get_salt<Salt>(bytesRead, blockSize));
            const size_t n = bytesRead / blockSize;
            const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(
                                                   bytes.constData()),
                                               bytes.size());
            gen.add_salt(original_size_salt);
            for (size_t i = 0; i < n; ++i) {
                auto chunk = bytes_span.subspan(i * blockSize, blockSize);
                auto inner_hash = hash128(gen, chunk);
                hash.first ^= inner_hash.first;
                hash.second ^= inner_hash.second;
            }
        }
        // Гарантированно затираем локальный рабочий буфер
        utils::erase_bytes(bytes);
    }
    return hash;
}

inline lfsr_hash::u128 gen_hash_for_pass_gen(const QByteArray &textBytes, uint seed,
                                              HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return gen_hash_for_pass_gen_impl(textBytes, seed, password::hash_gen);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return gen_hash_for_pass_gen_impl(textBytes, seed, password::hash_gen_v3);
}

template <typename Gens>
inline std::pair<uint64_t, uint64_t> gen_hash_for_storage_impl(const QByteArray &textBytes,
                                                              Gens &gen)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;
    constexpr size_t blockSize = 72;

    const int old_size = textBytes.size();

    // 1. Рассчитываем итоговый размер с паддингом ISO/IEC 9797-1 заранее
    const int res = (old_size + 1) % blockSize;
    const int padding_needed = 1 + (res != 0 ? blockSize - res : 0);
    const int final_size = old_size + padding_needed;

    // 2. Выделяем память один раз.
    QByteArray bytes;
    bytes.fill('\0', final_size);

    // 3. Копируем мастер-фразу в начало буфера (без realloc!)
    std::memcpy(bytes.data(), textBytes.constData(), old_size);

    // 4. Считаем промежуточный хэш от исходных данных (до паддинга)
    // Чтобы pin_to_hash не вызвал realloc внутри, передаем ему textBytes
    auto hash_fs = pin_to_hash_impl(textBytes, gen);

    // 5. Ручной ISO/IEC 9797-1 padd
    bytes[old_size] = static_cast<char>(0x80);

    const auto bytesRead = bytes.size();
    {
        const Salt original_size_salt
            = Tr::normalize(utils::get_salt<Salt>(bytesRead, blockSize));
        const size_t n = bytesRead / blockSize;
        const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(bytes.constData()),
                                           bytes.size());
        gen.add_salt(original_size_salt);
        for (size_t i = 0; i < n; ++i) {
            auto chunk = bytes_span.subspan(i * blockSize, blockSize);
            auto inner_hash = hash128(gen, chunk);
            hash_fs.first ^= inner_hash.first;
            hash_fs.second ^= inner_hash.second;
        }
    }

    utils::erase_bytes(bytes);
    return hash_fs;
}

inline lfsr_hash::u128 gen_hash_for_storage(const QByteArray &textBytes,
                                            HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return gen_hash_for_storage_impl(textBytes, password::hash_gen);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return gen_hash_for_storage_impl(textBytes, password::hash_gen_v3);
}

template <typename Gens>
inline std::pair<uint64_t, uint64_t> gen_hash_for_encryption_impl(const QByteArray &textBytes,
                                                                 Gens &gen)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;
    constexpr size_t blockSize = 128;

    const int old_size = textBytes.size();
    const int res = (old_size + 1) % blockSize;
    const int padding_needed = 1 + (res != 0 ? blockSize - res : 0);
    const int final_size = old_size + padding_needed;

    QByteArray bytes;
    bytes.fill('\0', final_size);
    std::memcpy(bytes.data(), textBytes.constData(), old_size);

    auto hash_enc = pin_to_hash_impl(textBytes, gen);

    bytes[old_size] = static_cast<char>(0x80);

    const auto bytesRead = bytes.size();
    {
        const Salt original_size_salt
            = Tr::normalize(utils::get_salt<Salt>(bytesRead, blockSize));
        const size_t n = bytesRead / blockSize;
        const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(bytes.constData()),
                                           bytes.size());

        gen.add_salt(original_size_salt);

        for (size_t i = 0; i < n; ++i) {
            auto chunk = bytes_span.subspan(i * blockSize, blockSize);
            auto inner_hash = hash128(gen, chunk);
            hash_enc.first ^= inner_hash.first;
            hash_enc.second ^= inner_hash.second;
        }
    }

    utils::erase_bytes(bytes);
    return hash_enc;
}

inline lfsr_hash::u128 gen_hash_for_encryption(const QByteArray &textBytes,
                                               HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return gen_hash_for_encryption_impl(textBytes, password::hash_gen);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return gen_hash_for_encryption_impl(textBytes, password::hash_gen_v3);
}

template <typename Gens>
inline std::pair<uint64_t, uint64_t> gen_hash_for_inner_encryption_impl(
    const QByteArray &textBytes, Gens &gen)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;
    constexpr size_t blockSize = 96;

    const int old_size = textBytes.size();
    const int res = (old_size + 1) % blockSize;
    const int padding_needed = 1 + (res != 0 ? blockSize - res : 0);
    const int final_size = old_size + padding_needed;

    QByteArray bytes;
    bytes.fill('\0', final_size);
    std::memcpy(bytes.data(), textBytes.constData(), old_size);

    auto hash_enc = pin_to_hash_impl(textBytes, gen);

    bytes[old_size] = static_cast<char>(0x80);

    const auto bytesRead = bytes.size();
    {
        const Salt original_size_salt
            = Tr::normalize(utils::get_salt<Salt>(bytesRead, blockSize));
        const size_t n = bytesRead / blockSize;
        const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(bytes.constData()),
                                           bytes.size());

        gen.add_salt(original_size_salt);

        for (size_t i = 0; i < n; ++i) {
            auto chunk = bytes_span.subspan(i * blockSize, blockSize);
            auto inner_hash = hash128(gen, chunk);
            hash_enc.first ^= inner_hash.first;
            hash_enc.second ^= inner_hash.second;
        }
    }
    utils::erase_bytes(bytes);
    return hash_enc;
}

inline lfsr_hash::u128 gen_hash_for_inner_encryption(const QByteArray &textBytes,
                                                     HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return gen_hash_for_inner_encryption_impl(textBytes, password::hash_gen);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return gen_hash_for_inner_encryption_impl(textBytes, password::hash_gen_v3);
}

inline void request_passwords(QFutureWatcher<QVector<lfsr8::u64>> &watcher, int password_len)
{
    using namespace password;
    const int Nw = (password_len * constants::num_of_passwords) / constants::password_len_per_u64
                   + 1;
    watcher.setFuture(worker->gen_n(pass_gen, Nw));
    watcher.waitForFinished();
    {
        QMutexLocker locker(&pswd_buff->mMutex);
        // Перед записью нового пула, если старый буфер не пуст,
        // принудительно затираем его остатки через volatile
        if (!pswd_buff->mPasswords.isEmpty()) {
            volatile lfsr8::u64 *data_ptr = reinterpret_cast<volatile lfsr8::u64 *>(
                pswd_buff->mPasswords.data());
            std::fill_n(data_ptr, pswd_buff->mPasswords.size(), 0);
        }
        QVector<lfsr8::u64> fresh_passwords = watcher.result();
        pswd_buff->mPasswords = std::move(fresh_passwords);
    }
    watcher.setFuture(QFuture<QVector<lfsr8::u64>>());
    qDebug() << "Passwords were requested.";
}

inline QString try_to_get_password(int len, int level)
{
    auto *buffer = password::pswd_buff();
    QMutexLocker locker(&buffer->mMutex);

    if (len <= 0)
        return QString();

    QByteArray pswd_buffer;
    pswd_buffer.reserve(len + 16);

    while (pswd_buffer.size() < len) {
        if (buffer->mPasswords.empty()) {
            utils::erase_bytes(pswd_buffer);
            return QString();
        }

        lfsr8::u64 raw64 = buffer->mPasswords.last();

        // Зануляем ячейку в векторе
        volatile lfsr8::u64 *cell_ptr = reinterpret_cast<volatile lfsr8::u64 *>(
            &buffer->mPasswords.last());
        *cell_ptr = 0;
        buffer->mPasswords.removeLast();

        uint32_t high = static_cast<uint32_t>(raw64 >> 32);
        uint32_t low = static_cast<uint32_t>(raw64 & 0xFFFFFFFF);

        // Получаем фрагменты в виде QByteArray
        QByteArray chunk_low = (level == 0) ? encode_u32_simple_level(low)
                                            : encode_u32_hard_level(low);
        QByteArray chunk_high = (level == 0) ? encode_u32_simple_level(high)
                                             : encode_u32_hard_level(high);

        pswd_buffer.append(chunk_low);
        if (pswd_buffer.size() < len) {
            pswd_buffer.append(chunk_high);
        }

        // ГАРАНТИРОВАННО уничтожаем временные чанки сразу после использования!
        utils::erase_bytes(chunk_low);
        utils::erase_bytes(chunk_high);

        // Стираем локальные копии чисел на стеке правильно:
        utils::erase_raw_bytes(reinterpret_cast<uint8_t *>(&raw64), sizeof(raw64));
        utils::erase_raw_bytes(reinterpret_cast<uint8_t *>(&high), sizeof(high));
        utils::erase_raw_bytes(reinterpret_cast<uint8_t *>(&low), sizeof(low));
    }

    if (pswd_buffer.size() > len) {
        // resize() только уменьшит size, но не сотрёт отброшенные байты.
        // Поэтому сначала затираем хвост, и лишь потом обрезаем.
        utils::erase_bytes_tail(pswd_buffer, len);
    }

    // Создаем строку Qt в самый последний момент
    QString final_password = QString::fromUtf8(pswd_buffer);

    // Уничтожаем сборочный буфер
    utils::erase_bytes(pswd_buffer);

    // Глубокая очистка "хвоста" внутренней памяти вектора паролей, если он стал пуст
    if (buffer->mPasswords.empty()) {
        int old_capacity = buffer->mPasswords.capacity();
        volatile lfsr8::u64 *raw_data = reinterpret_cast<volatile lfsr8::u64 *>(
            buffer->mPasswords.data());
        std::fill_n(raw_data, old_capacity, 0);

        // Сбрасываем capacity в 0 через swap
        QVector<lfsr8::u64>().swap(buffer->mPasswords);
    }

    return final_password;
}

template <typename Gens>
inline QString generate_storage_name_impl(const lfsr_hash::u128 &hash, Gens &gen)
{
    using Tr = gen_traits<Gens>;
    using Salt = typename Tr::salt;
    static constexpr auto allowed{"0123456789abcdefghijklmnopqrstuvwxyz"};
    const int allowed_len = std::strlen(allowed);
    if (allowed_len < 36) {
        qDebug() << "Allowed alphabet is small.";
        return "";
    }
    if (allowed_len > 36) {
        qDebug() << "Allowed alphabet is big.";
        return "";
    }
    constexpr int buffer_len = 64;
    uint8_t b_[buffer_len]{};
    if (buffer_len < 2 * 8) {
        return "";
    }
    for (int i = 0; i < 8; ++i) {
        b_[2 * i] = hash.first >> 8 * i;
        b_[2 * i + 1] = hash.second >> 8 * i;
    }

    const auto &bytes_span = std::span(reinterpret_cast<const std::byte *>(b_), buffer_len);
    gen.add_salt(Tr::normalize(utils::hash_to_salt<Salt>(hash)));
    auto hash2 = hash128(gen, bytes_span);
    QString name;
    for (int i = 0; i < 8; ++i) {
        name.push_back(allowed[(hash2.first >> 8 * i) % 36]);
        name.push_back(allowed[(hash2.second >> 8 * i) % 36]);
    }
    for (int i = 0; i < 8; ++i) {
        b_[16 + 2 * i] = hash2.first >> 8 * i;
        b_[16 + 2 * i + 1] = hash2.second >> 8 * i;
    }
    gen.add_salt(Tr::normalize(utils::hash_to_salt<Salt>(hash2)));
    utils::clear_lfsr_hash(hash2);
    auto hash3 = hash128(gen, bytes_span);
    for (int i = 0; i < 8; ++i) {
        name.push_back(allowed[(hash3.first >> 8 * i) % 36]);
        name.push_back(allowed[(hash3.second >> 8 * i) % 36]);
    }
    utils::clear_lfsr_hash(hash3);
    utils::erase_raw_bytes(b_, buffer_len);
    return name;
}

inline QString generate_storage_name(const lfsr_hash::u128 &hash,
                                     HashMode mode = HashMode::V4)
{
    if (mode == HashMode::V4) {
        gen_traits<lfsr_hash::gens>::prepare(password::hash_gen, mode);
        return generate_storage_name_impl(hash, password::hash_gen);
    }
    gen_traits<lfsr_hash_v3::gens>::prepare(password::hash_gen_v3, mode);
    return generate_storage_name_impl(hash, password::hash_gen_v3);
}

} // namespace utils_global

#endif // UTILS_GLOBAL_H
