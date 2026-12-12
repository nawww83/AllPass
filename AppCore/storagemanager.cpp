#include "storagemanager.h"
#include "constants.h"
#include "crypto_table_item.h"
#include "global_data.h"
#include "utils.h"
#include "utils_global.h"

#ifdef __unix__
    #undef OS_Windows
#elif defined(_WIN32) || defined(WIN32)
    #define OS_Windows
    #include <windows.h>
    #include <sddl.h>
    #include <accctrl.h>
    #include <aclapi.h>
#endif

#include <QTableWidget>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMessageBox>
#include <QSet>

#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    #include <QStringEncoder>
#endif

#include <random> // std::random_device

Q_GLOBAL_STATIC(QSet<QString>, g_supported_as_version_1);

// Каталог хранилища: всегда рядом с исполняемым файлом, а не в текущем
// каталоге процесса. Иначе при запуске из IDE (CWD = каталог сборки) база
// создавалась в одном месте, а при запуске из другого — «терялась».
static QString storage_directory()
{
    return QCoreApplication::applicationDirPath();
}

#ifdef OS_Windows
static void do_hidden(wchar_t *fileLPCWSTR)
{
    int attr = GetFileAttributes(fileLPCWSTR);
    if ((attr & FILE_ATTRIBUTE_HIDDEN) == 0) {
        SetFileAttributes(fileLPCWSTR, attr | FILE_ATTRIBUTE_HIDDEN);
    }
}

// Измененная функция для защиты файла (совместимая с LLVM-MinGW)
static void restrict_file_access(const QString &filePath)
{
    // SDDL строка: D:P — защищенный DACL (без наследования)
    // (A;;FA;;;OW) — Разрешить (A) Полный Доступ (FA) Владельцу объекта (OW)
    PCWSTR sddl = L"D:P(A;;FA;;;OW)";

    PSECURITY_DESCRIPTOR pSD = nullptr;
    ULONG size = 0;

    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSD, &size)) {
        PACL pDacl = nullptr;
        BOOL daclPresent = FALSE;
        BOOL daclDefaulted = FALSE;

        if (GetSecurityDescriptorDacl(pSD, &daclPresent, &pDacl, &daclDefaulted) && daclPresent) {
            // Создаем неконстантный буфер wstring для обхода жестких требований MinGW
            std::wstring mutablePath = filePath.toStdWString();

            // Применяем DACL и явно защищаем его от унаследованных прав
            SetNamedSecurityInfoW(mutablePath.data(), // Передаем некостантный указатель wchar_t*
                                  SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, pDacl, nullptr);
        }
        if (pSD) {
            LocalFree(pSD);
        }
    }
}
#endif

namespace api_v1 {

static void finalize_encryption(Encryption &enc)
{
    while (enc.counter > 0) {
        enc.gamma_gen->back_u64();
        enc.counter--;
    }
    enc.counter = 0;
    enc.aligner64 = 0;
    enc.gamma = 0;
}

static void init_encryption(Encryption &enc, uint seed)
{
    enc.aligner64 = 0;
    // Защита от повторной инициализации
    if (enc.counter != 0) {
        qDebug() << "Warning: enc.counter is not zero during init. Finalizing first.";
        finalize_encryption(enc);
    }
    const int steps = 512 + (seed % 65536u);
    for (int i = 0; i < steps; ++i) {
        enc.gamma_gen->next_u64();
        enc.counter++;
    }
    enc.gamma = 0;
}

static void encrypt256_inner(const QByteArray &in, QByteArray &out, Encryption &enc)
{
    if (in.size() % 256 != 0) {
        qDebug() << "Encryption error: data size is not a 256*k bytes";
        return;
    }
    if (!enc.gamma_gen)
        return; // Защита от nullptr
    for (auto it = in.begin(); it != in.end(); it++) {
        if (enc.aligner64 % sizeof(lfsr_rng::u64) == 0) {
            enc.gamma = enc.gamma_gen->next_u64();
            enc.counter++;
        }
        uint8_t b = *it;
        out.push_back(char(b) ^ char(enc.gamma));
        enc.gamma >>= CHAR_BIT;
        ++enc.aligner64;
    }
}

static void decrypt256_inner(const QByteArray &in, QByteArray &out, Encryption &dec)
{
    if (in.size() % 256 != 0) {
        qDebug() << "Inner decryption error: data size is not a 256*k bytes";
        return;
    }
    if (!dec.gamma_gen)
        return; // Защита от nullptr
    for (auto it = in.begin(); it != in.end(); it++) {
        if (dec.aligner64 % sizeof(lfsr_rng::u64) == 0) {
            dec.gamma = dec.gamma_gen->next_u64();
            dec.counter++;
        }
        uint8_t b = *it;
        out.push_back(char(b) ^ char(dec.gamma));
        dec.gamma >>= CHAR_BIT;
        ++dec.aligner64;
    }
}

static void encrypt(const QByteArray &in, QByteArray &out, Encryption &enc)
{
    if (!enc.gamma_gen)
        return; // Защита от nullptr
    for (auto it = in.begin(); it != in.end(); it++) {
        if (enc.aligner64 % sizeof(lfsr_rng::u64) == 0) {
            enc.gamma = enc.gamma_gen->next_u64();
            enc.counter++;
        }
        uint8_t b = *it;
        const int rot = enc.gamma % CHAR_BIT;
        b = utils::rotr8(b, rot);
        out.push_back(char(b) ^ char(enc.gamma));
        enc.gamma >>= CHAR_BIT;
        ++enc.aligner64;
    }
}

static void decrypt(const QByteArray &in, QByteArray &out, Encryption &dec)
{
    if (!dec.gamma_gen)
        return; // Защита от nullptr
    for (auto it = in.begin(); it != in.end(); it++) {
        if (dec.aligner64 % sizeof(lfsr_rng::u64) == 0) {
            dec.gamma = dec.gamma_gen->next_u64();
            dec.counter++;
        }
        const int rot = dec.gamma % CHAR_BIT;
        uint8_t b = *it ^ char(dec.gamma);
        b = utils::rotl8(b, rot);
        out.push_back(char(b));
        dec.gamma >>= CHAR_BIT;
        ++dec.aligner64;
    }
}

static void encode_dlog256(const QByteArray &in, QByteArray &out, uint8_t key_byte)
{
    constexpr int p = 257;
    const int n = in.size();
    out.resize(n);
    const int ch = n / (p - 1);

    for (int i = 0; i < ch; ++i) {
        // Уникальный генератор для каждого блока
        uint8_t crypto_index = static_cast<uint8_t>(key_byte + i);
        const int a = const_arr::goods[crypto_index % std::ssize(const_arr::goods)];

        int x = a;
        int counter = 0;
        while (counter++ < (p - 1)) {
            if (x <= 0 || x >= p)
                x = 1; // Защита от потенциального повреждения памяти

            out[i * (p - 1) + x - 1] = in[i * (p - 1) + counter - 1];
            x = (x * a) % p;
        }
    }
}

static void decode_dlog256(const QByteArray &in, QByteArray &out, uint8_t key_byte)
{
    constexpr int p = 257;
    const int n = in.size();
    if (n % (p - 1) != 0) {
        qDebug() << "Decode dlog256 error: bad size";
        return;
    }
    out.resize(n);
    const int ch = n / (p - 1);

    for (int i = 0; i < ch; ++i) {
        uint8_t crypto_index = static_cast<uint8_t>(key_byte + i);
        const int a = const_arr::goods[crypto_index % std::ssize(const_arr::goods)];

        int x = a;
        int counter = 0;
        while (counter++ < (p - 1)) {
            if (x <= 0 || x >= p)
                x = 1;

            out[i * (p - 1) + counter - 1] = in[i * (p - 1) + x - 1];
            x = (x * a) % p;
        }
    }
}

static void insert_hash128(QByteArray &bytes, HashMode mode)
{
    if (bytes.size() % 128 != 0) {
        qDebug() << "Insert hash128 error: input size is not a 128*k bytes: " << bytes.size();
        return;
    }

    const auto hash = utils_global::hash_blocks(bytes, 128, mode);

    // Пишем хэш через чистый временный буфер, исключая мусор resize
    constexpr size_t hash_size = sizeof(lfsr_hash::u128); // 16 байт
    QByteArray hash_buf;
    hash_buf.fill('\0', static_cast<int>(hash_size));

    std::memcpy(hash_buf.data(), reinterpret_cast<const char *>(&hash), hash_size);
    bytes.append(hash_buf);
    utils::erase_bytes(hash_buf);
}

static bool extract_and_check_hash128(QByteArray &bytes, HashMode mode)
{
    // 1. Разрываем неявные связи (CoW), гарантируя монопольное владение буфером
    bytes.detach();

    if (bytes.size() % 16 != 0) {
        qDebug() << "Extract hash128 error: input size is not a 16*k bytes: " << bytes.size();
        return false;
    }

    constexpr size_t hash_size = sizeof(lfsr_hash::u128); // 16 байт
    if (bytes.size() < static_cast<int>(hash_size)) {
        qDebug() << "Small size while hash128 extracting: " << bytes.size();
        return false;
    }

    lfsr_hash::u128 extracted_hash;
    const int hash_offset = bytes.size() - hash_size;

    // Извлекаем хэш из хвоста массива
    std::copy_n(bytes.constData() + hash_offset, hash_size, reinterpret_cast<char *>(&extracted_hash));

    // 2. Затираем оригинальный хэш в ОЗУ через нашу надежную erase_bytes.
    // Передаем указатель точно на начало хэша в хвосте буфера.
    uint8_t *hash_tail_ptr = reinterpret_cast<uint8_t *>(bytes.data() + hash_offset);
    utils::erase_raw_bytes(hash_tail_ptr, hash_size);

    // Отрезаем хэш от массива. Теперь в хвосте гарантированно лежат нули.
    bytes.resize(hash_offset);

    // Вычисляем хэш от оставшихся данных для проверки
    auto calculated_hash = utils_global::hash_blocks(bytes, 128, mode);

    // 3. CONSTANT-TIME СРАВНЕНИЕ ХЭШЕЙ
    // Полностью исключает утечки по времени (Timing Attacks)
    uint64_t diff = 0;
    diff |= (extracted_hash.first ^ calculated_hash.first);
    diff |= (extracted_hash.second ^ calculated_hash.second);

    // Очищаем локальные копии хэшей на стеке перед выходом
    utils::clear_lfsr_hash(extracted_hash);
    utils::clear_lfsr_hash(calculated_hash);

    return diff == 0;
}

// S-Box для нелинейности
static constexpr unsigned char SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

// Эта проверка не занимает времени при работе программы,
// она сработает только в момент компиляции.
static constexpr bool validate_sbox()
{
    bool seen[256] = {false};
    for (int i = 0; i < 256; ++i) {
        if (seen[SBOX[i]])
            return false;
        seen[SBOX[i]] = true;
    }
    return true;
}

static_assert(sizeof(SBOX) == 256, "SBOX must have 256 elements!");
static_assert(validate_sbox(), "SBOX must be a valid permutation (no duplicates)!");

// Секретная соль (выберите любое число от 1 до 255)
// Изменение этого числа полностью меняет все результаты CRC
static constexpr uchar SECRET_SALT = 0x5A;

// Объект-вычислитель для одного прохода
struct CRCProcessor
{
    int b_mod, s_mod, s0;
    bool init_swap;

    uchar crc = SECRET_SALT;
    int sequence;
    bool current_swap;

    // Конструктор инициализирует начальное состояние
    CRCProcessor(int b, int s, bool sw, int _s0)
        : b_mod(b), s_mod(s), s0(_s0), init_swap(sw), sequence(_s0), current_swap(sw)
    {
    }

    // Обработка одного байта
    inline void process(int i, uchar byte)
    {
        const bool doit = current_swap ? i % b_mod != 0 : i % b_mod == 0;
        sequence = doit ? (sequence % b_mod) + 1 : sequence + 1;

        uchar mul = doit ? static_cast<uchar>(sequence ^ crc) : 0;
        crc = SBOX[crc ^ static_cast<uchar>(mul * byte)];
        crc = static_cast<uchar>((crc << 3) | (crc >> 5));

        if (s_mod > 0 && (i % s_mod) == 0)
            current_swap = !current_swap;
    }
};

static QByteArray encode_crc(const QByteArray &data)
{
    // Создаем кортеж со всеми 16 процессорами.
    auto processors = std::make_tuple(
        CRCProcessor(119, 140, false, 10), CRCProcessor(15, 106, false, 10), CRCProcessor(20, 74, false, 10),
        CRCProcessor(65, 41, false, 10), CRCProcessor(119, 140, true, 10), CRCProcessor(15, 106, true, 10),
        CRCProcessor(20, 74, true, 10), CRCProcessor(65, 41, true, 10),

        CRCProcessor(208, 201, false, 61), CRCProcessor(1, 109, false, 61), CRCProcessor(119, 26, false, 61),
        CRCProcessor(20, 203, false, 61), CRCProcessor(208, 201, true, 61), CRCProcessor(1, 109, true, 61),
        CRCProcessor(119, 26, true, 61), CRCProcessor(20, 203, true, 61));

    uchar c1 = SECRET_SALT ^ 0xFF;

    // Единственный проход по данным
    for (int i = 1; i <= data.size(); ++i) {
        uchar byte = static_cast<uchar>(data.at(i - 1));
        c1 = SBOX[c1 ^ byte];

        // Применяем лямбду ко всем элементам кортежа
        std::apply(
            [i, byte](auto &...p) {
                (p.process(i, byte), ...); // Fold expression (C++17)
            },
            processors);
    }

    // Сборка результата
    QByteArray out;
    out.reserve(17);
    out.append(static_cast<char>(c1));

    std::apply([&out](auto &...p) { (out.append(static_cast<char>(p.crc)), ...); }, processors);

    return out;
}

static bool decode_crc(const QByteArray &data, const QByteArray &received_crc)
{
    if (received_crc.size() != 17)
        return false;
    return (encode_crc(data) == received_crc);
}

} // api_v1

StorageManager::StorageManager()
{
    // Версии, которые умеет читать эта сборка. Новые версии ПО добавлять
    // сюда, старые — не удалять: иначе ранее созданные базы перестанут
    // открываться. v4.00 и v4.01 — один формат (разные версии ПО).
    *g_supported_as_version_1 =
        QSet{QString("v3.00"), QString("v3.01"), QString("v3.02"), QString("v4.00"), QString("v4.01")};

    // Новые хранилища создаются в актуальном формате.
    mVersionLabel = QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
    mHashMode = HashMode::V4;
}

template <int version>
QByteArray do_encode(QByteArray &encoded_string, Encryption &enc, Encryption &enc_inner, HashMode mode)
{
    QByteArray out;
#define my_encode(ns, K, R)                                                                                            \
    ns::init_encryption(enc, 0);                                                                                       \
    utils::padd<K>(encoded_string);                                                                                    \
    const int N = encoded_string.length();                                                                             \
    const int Q = N / K;                                                                                               \
    QByteArray crc;                                                                                                    \
    const auto it = encoded_string.cbegin();                                                                           \
    for (int q = 0; q < Q; ++q) {                                                                                      \
        QByteArray in(it + q * K, K);                                                                                  \
        crc.append(ns::encode_crc(in));                                                                                \
        utils::erase_bytes(in);                                                                                        \
    }                                                                                                                  \
    encoded_string.append(crc);                                                                                        \
    if (encoded_string.length() % (K + R) != 0) {                                                                      \
        qDebug() << "CRC encode failure: output size is not a multpile of " << (K + R) << " : "                        \
                 << encoded_string.size() << ", Q: " << Q;                                                             \
        ns::finalize_encryption(enc);                                                                                  \
        utils::erase_bytes(encoded_string); /* Затираем при ошибке */                                 \
        utils::erase_bytes(crc);                                                                                       \
        return {};                                                                                                     \
    }                                                                                                                  \
    uint32_t seed2 = std::random_device{}();                                                                           \
    ns::init_encryption(enc_inner, seed2);                                                                             \
    QByteArray encrypted_inner;                                                                                        \
    ns::encrypt256_inner(encoded_string, encrypted_inner, enc_inner);                                                  \
    QByteArray permuted;                                                                                               \
    uint8_t dlog_key = static_cast<uint8_t>(seed2 & 0xFF);                                                             \
    ns::encode_dlog256(encrypted_inner, permuted, dlog_key);                                                           \
    ns::insert_hash128(permuted, mode);                                                                                \
    crc = utils::xor_data_by_seed(crc, seed2);                                                                         \
    permuted.append(crc);                                                                                              \
    QByteArray seed_b = utils::seed_to_bytes(seed2);                                                                   \
    permuted.append(seed_b);                                                                                           \
    ns::encrypt(permuted, out, enc);                                                                                   \
    ns::finalize_encryption(enc);                                                                                      \
    ns::finalize_encryption(enc_inner);                                                                                \
                                                                                                                       \
    /* Жестко затираем оригинальный буфер открытого текста, */           \
    /* который был дополнен и модифицирован внутри do_encode */                  \
    utils::erase_bytes(encoded_string);                                                                                \
                                                                                                                       \
    /* Затираем промежуточные секретные буферы перед выходом */        \
    utils::erase_bytes(encrypted_inner);                                                                               \
    utils::erase_bytes(permuted);                                                                                      \
    utils::erase_bytes(crc);                                                                                           \
    utils::erase_bytes(seed_b);                                                                                        \
    volatile uint32_t *p_seed = &seed2;                                                                                \
    *p_seed = 0;

    if constexpr (version == 1) {
        my_encode(api_v1, (256 - 17), 17);
    }
#undef my_encode
    return out;
}

template <int version> QByteArray do_decode(QByteArray &data, Encryption &dec, Encryption &dec_inner, HashMode mode)
{
    QByteArray decoded_data;
#define my_decode(ns, K, R)                                                                                                                                \
    constexpr int hash_size = 16;                                                                                                                          \
    ns::init_encryption(dec, 0);                                                                                                                           \
    QByteArray decrypted;                                                                                                                                  \
    ns::decrypt(data, decrypted, dec);                                                                                                                     \
    decrypted.detach();                                                                                                                                    \
                                                                                                                                                           \
    if (decrypted.size() < static_cast<int>(sizeof(uint32_t))) {                                                                                           \
        qDebug() << "Decode failure: input size is too small: " << decrypted.size();                                                                       \
        ns::finalize_encryption(dec);                                                                                                                      \
        return {};                                                                                                                                         \
    }                                                                                                                                                      \
                                                                                                                                                           \
    /* 1. Извлекаем 4 байта случайного сида с самого конца массива */                                       \
    uint32_t seed2 = utils::seed_from_bytes_pop_back(decrypted);                                                                                           \
                                                                                                                                                           \
    /* 2. Рассчитываем Q по физическому размеру оставшегося крипто-блока */                          \
    const int block_divider = (K + 2 * R);                                                                                                                 \
    const int Q = (decrypted.size() - hash_size) / block_divider;                                                                                          \
    const int Res = (decrypted.size() - hash_size) % block_divider;                                                                                        \
                                                                                                                                                           \
    if (Res != 0 || Q <= 0) {                                                                                                                              \
        qDebug() << "CRC decode failure: input size bad: " << decrypted.size() << ", Q: " << Q;                                                            \
        ns::finalize_encryption(dec);                                                                                                                      \
        utils::erase_bytes(decrypted);                                                                                                                     \
        return {};                                                                                                                                         \
    }                                                                                                                                                      \
                                                                                                                                                           \
    const int single_crc_block_len = Q * R;                                                                                                                \
    const int decrypted_crc_offset = decrypted.size() - single_crc_block_len;                                                                              \
                                                                                                                                                           \
    /* 3. Извлекаем внешний блок CRC с хвоста массива в ПРЯМОМ блочном порядке */                   \
    QByteArray crc(decrypted.constData() + decrypted_crc_offset, single_crc_block_len);                                                                    \
                                                                                                                                                           \
    /* Дешифруем извлеченный CRC на чистом состоянии генераторов */                                        \
    crc = utils::xor_data_by_seed(crc, seed2);                                                                                                             \
                                                                                                                                                           \
    /* Физически затираем и отсекаем блок CRC с самого конца массива decrypted */                         \
    uint8_t *crc_clear_ptr = reinterpret_cast<uint8_t *>(decrypted.data()) + decrypted_crc_offset;                                                         \
    utils::erase_raw_bytes(crc_clear_ptr, single_crc_block_len);                                                                                           \
    decrypted.resize(decrypted_crc_offset);                                                                                                                \
                                                                                                                                                           \
    /* 4. Теперь в самом хвосте decrypted остался чистый 16-байтный хэш. Проверяем его */             \
    if (!ns::extract_and_check_hash128(decrypted, mode)) {                                                                                                 \
        qDebug() << "Hash128 check failure.";                                                                                                              \
        ns::finalize_encryption(dec);                                                                                                                      \
        utils::erase_bytes(crc);                                                                                                                           \
        utils::erase_bytes(decrypted);                                                                                                                     \
        return {};                                                                                                                                         \
    }                                                                                                                                                      \
                                                                                                                                                           \
    QByteArray depermuted;                                                                                                                                 \
    uint8_t dlog_key = static_cast<uint8_t>(seed2 & 0xFF);                                                                                                 \
    ns::decode_dlog256(decrypted, depermuted, dlog_key);                                                                                                   \
                                                                                                                                                           \
    ns::init_encryption(dec_inner, seed2);                                                                                                                 \
    ns::decrypt256_inner(depermuted, decoded_data, dec_inner);                                                                                             \
    decoded_data.detach();                                                                                                                                 \
                                                                                                                                                           \
    if (decoded_data.size() < single_crc_block_len) {                                                                                                      \
        ns::finalize_encryption(dec);                                                                                                                      \
        ns::finalize_encryption(dec_inner);                                                                                                                \
        utils::erase_bytes(crc);                                                                                                                           \
        utils::erase_bytes(decrypted);                                                                                                                     \
        utils::erase_bytes(depermuted);                                                                                                                    \
        utils::erase_bytes(decoded_data);                                                                                                                  \
        return {};                                                                                                                                         \
    }                                                                                                                                                      \
                                                                                                                                                           \
    /* 5. Извлекаем внутренний crc_copy из расшифрованных данных в ПРЯМОМ блочном порядке */ \
    const int decoded_crc_offset = decoded_data.size() - single_crc_block_len;                                                                             \
    QByteArray crc_copy(decoded_data.constData() + decoded_crc_offset, single_crc_block_len);                                                              \
                                                                                                                                                           \
    uint8_t *decoded_tail_ptr = reinterpret_cast<uint8_t *>(decoded_data.data()) + decoded_crc_offset;                                                     \
    utils::erase_raw_bytes(decoded_tail_ptr, single_crc_block_len);                                                                                        \
    decoded_data.resize(decoded_crc_offset);                                                                                                               \
                                                                                                                                                           \
    /* Constant-Time побайтовая сверка CRC */                                                                                              \
    uint8_t diff = 0;                                                                                                                                      \
    if (crc.size() != crc_copy.size()) {                                                                                                                   \
        diff = 1;                                                                                                                                          \
    } else {                                                                                                                                               \
        const uint8_t *p_crc = reinterpret_cast<const uint8_t *>(crc.constData());                                                                         \
        const uint8_t *p_copy = reinterpret_cast<const uint8_t *>(crc_copy.constData());                                                                   \
        for (int i = 0; i < crc.size(); ++i) {                                                                                                             \
            diff |= (p_crc[i] ^ p_copy[i]);                                                                                                                \
        }                                                                                                                                                  \
    }                                                                                                                                                      \
                                                                                                                                                           \
    if (diff != 0) {                                                                                                                                       \
        qDebug() << "CRC decode failure: crc != crc_copy.";                                                                                                \
        ns::finalize_encryption(dec);                                                                                                                      \
        ns::finalize_encryption(dec_inner);                                                                                                                \
        utils::erase_bytes(crc);                                                                                                                           \
        utils::erase_bytes(crc_copy);                                                                                                                      \
        utils::erase_bytes(decrypted);                                                                                                                     \
        utils::erase_bytes(depermuted);                                                                                                                    \
        utils::erase_bytes(decoded_data);                                                                                                                  \
        return {};                                                                                                                                         \
    }                                                                                                                                                      \
                                                                                                                                                           \
    /* Проверка блочной целостности S-Box CRC */                                                                                 \
    const auto it = decoded_data.cbegin();                                                                                                                 \
    const auto it_crc = crc_copy.cbegin();                                                                                                                 \
    for (int q = 0; q < Q; ++q) {                                                                                                                          \
        const QByteArray in(it + q * K, K);                                                                                                                \
        QByteArray crc_(it_crc + q * R, R);                                                                                                                \
        if (!ns::decode_crc(in, crc_)) {                                                                                                                   \
            qDebug() << "CRC: storage data failure, q: " << q;                                                                                             \
            ns::finalize_encryption(dec);                                                                                                                  \
            ns::finalize_encryption(dec_inner);                                                                                                            \
            utils::erase_bytes(crc);                                                                                                                       \
            utils::erase_bytes(crc_copy);                                                                                                                  \
            utils::erase_bytes(decrypted);                                                                                                                 \
            utils::erase_bytes(depermuted);                                                                                                                \
            utils::erase_bytes(decoded_data);                                                                                                              \
            return {};                                                                                                                                     \
        }                                                                                                                                                  \
    }                                                                                                                                                      \
                                                                                                                                                           \
    ns::finalize_encryption(dec);                                                                                                                          \
    ns::finalize_encryption(dec_inner);                                                                                                                    \
    utils::dpadd(decoded_data);                                                                                                                            \
    utils::erase_bytes(crc);                                                                                                                               \
    utils::erase_bytes(crc_copy);                                                                                                                          \
    utils::erase_bytes(decrypted);                                                                                                                         \
    utils::erase_bytes(depermuted);

    if constexpr (version == 1) {
        my_decode(api_v1, (256 - 17), 17);
    }
#undef my_decode
    return decoded_data;
}

bool StorageManager::SaveToStorage(const QTableWidget *const ro_table, bool save_to_tmp)
{
    const QString &file_name = save_to_tmp ? mStorageNameTmp : mStorageName;
    if (file_name.isEmpty()) {
        qWarning() << "Empty storage name, nothing to save.";
        return false;
    }
    if (!mEnc.gamma_gen->is_succes() || !mEncInner.gamma_gen->is_succes()) {
        qDebug() << "Encryption generators are not ready.";
        return false;
    }

    QByteArray packed_data_bytes;
    packed_data_bytes.reserve(ro_table->rowCount() * ro_table->columnCount() * 16);

    const char col_byte = static_cast<char>(symbols::col_delimiter.unicode()); // 0x1F
    const char row_byte = static_cast<char>(symbols::row_delimiter.unicode()); // 0x1E
    const char end_byte = static_cast<char>(symbols::end_message.unicode());   // 0x03
    const char empty_byte = static_cast<char>(symbols::empty_item.unicode());  // 0x08

    for (int row = 0; row < ro_table->rowCount(); ++row) {
        for (int col = 0; col < ro_table->columnCount(); ++col) {
            const QTableWidgetItem *cell = ro_table->item(row, col);
            if (cell) {
                if (col == constants::pswd_column_idx) {
                    // DisplayRole у пароля — маска, сохранять нужно secret().
                    const auto *crypto = dynamic_cast<const CryptoTableItem *>(cell);
                    if (!crypto || crypto->secretIsEmpty()) {
                        packed_data_bytes.append(empty_byte);
                    } else {
                        QByteArray cell_bytes = crypto->secret().toUtf8();
                        packed_data_bytes.append(cell_bytes);
                        utils::erase_bytes(cell_bytes);
                    }
                } else {
                    const QString txt = cell->text();
                    if (txt.isEmpty()) {
                        packed_data_bytes.append(empty_byte);
                    } else {
                        QByteArray cell_bytes = txt.toUtf8();
                        packed_data_bytes.append(cell_bytes);
                        utils::erase_bytes(cell_bytes);
                    }
                }
            } else {
                packed_data_bytes.append(empty_byte);
            }

            if (col < ro_table->columnCount() - 1) {
                packed_data_bytes.append(col_byte);
            }
        }

        if (row < ro_table->rowCount() - 1) {
            packed_data_bytes.append(row_byte);
        }
    }
    packed_data_bytes.append(end_byte);

    QByteArray encoded_data_bytes;
    encoded_data_bytes = do_encode<1>(packed_data_bytes, mEnc, mEncInner, mHashMode);

    utils::erase_bytes(packed_data_bytes);

    if (encoded_data_bytes.isEmpty()) {
        qWarning() << "Encryption returned empty data, nothing to save.";
        return false;
    }

    {
        // Метка в хвосте — версия ПО, которая сохраняет базу. Для формата v4
        // всегда пишем текущую версию: после сохранения в новой версии база
        // честно показывает, что последней её записала она. Старые форматы
        // (v3.x), которые не удалось сконвертировать, сохраняют свою метку —
        // иначе файл перестал бы читаться.
        QString version_to_write = mVersionLabel;
        if (mHashMode == HashMode::V4 || version_to_write.isEmpty()) {
            version_to_write = QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
            mVersionLabel = version_to_write;
        }
        encoded_data_bytes.append(version_to_write.toUtf8());
    }

    // Запись одного файла с проверкой результата: QFile::write() может записать
    // меньше байт (нет места, обрыв, read-only том) — раньше это игнорировалось.
    const auto write_file = [&encoded_data_bytes](const QString &path) -> bool {
        QFile f(path);
        if (!f.open(QFile::WriteOnly)) {
            qWarning() << "Cannot open file for writing:" << path;
            return false;
        }
        const qint64 written = f.write(encoded_data_bytes);
        f.close();
        if (written != encoded_data_bytes.size()) {
            qWarning() << "Short write:" << path << written << "of" << encoded_data_bytes.size();
            return false;
        }
        return true;
    };

    if (!write_file(file_name)) {
        if (save_to_tmp)
            return false;

        // Основное хранилище записать не удалось — пытаемся спасти резервную копию.
        if (!write_file(mStorageNameBackUp)) {
            QMessageBox mb;
            mb.critical(nullptr, QString::fromUtf8("Ошибка сохранения."),
                        QString::fromUtf8("Файловая ошибка сохранения таблицы в хранилище."));
            return false;
        }
#ifdef OS_Windows
        do_hidden(mStorageNameBackUp.toStdWString().data());
        restrict_file_access(mStorageNameBackUp);
#else
        QFile::setPermissions(mStorageNameBackUp, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
        return false;
    }

#ifdef OS_Windows
    restrict_file_access(file_name);
#else
    QFile::setPermissions(file_name, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif

    if (save_to_tmp)
        return true;

    if (!write_file(mStorageNameBackUp)) {
        QMessageBox mb;
        mb.warning(nullptr, QString::fromUtf8("Резервная копия не создана."),
                   QString::fromUtf8("Хранилище сохранено, но резервную копию создать не удалось."));
    } else {
#ifdef OS_Windows
        do_hidden(mStorageNameBackUp.toStdWString().data());
        restrict_file_access(mStorageNameBackUp);
#else
        QFile::setPermissions(mStorageNameBackUp, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
    }
    return true;
}

Loading_Errors StorageManager::LoadFromStorage(QTableWidget *const wr_table, FileTypes type)
{
    const auto &file_name = [this, type]() -> QString {
        switch (type) {
        case FileTypes::BACKUP:
            return mStorageNameBackUp;
        case FileTypes::TEMPORARY:
            return mStorageNameTmp;
        default:
            return mStorageName;
        }
    }();

    if (file_name.isEmpty())
        return Loading_Errors::EMPTY_STORAGE;
    if (!mDec.gamma_gen->is_succes() || !mDecInner.gamma_gen->is_succes())
        return Loading_Errors::EMPTY_ENCRYPTION;
    if (wr_table->rowCount() > 0)
        return Loading_Errors::TABLE_IS_NOT_EMPTY;

    QFile file(file_name);
    QByteArray decoded_data_bytes;

    if (file.open(QFile::ReadOnly)) {
        QByteArray raw_data = file.readAll();
        file.close();

        if (raw_data.isEmpty())
            return Loading_Errors::EMPTY_TABLE;
        raw_data.detach();

        // Строка версии имеет фиксированную длину 5 байт
        constexpr int version_len = 5;

        if (raw_data.size() < version_len + 4) {
            utils::erase_bytes(raw_data);
            return Loading_Errors::UNKNOWN_FORMAT;
        }

        const int version_start_offset = raw_data.size() - version_len;

        // 1. Извлекаем строку версии из константной памяти оригинального массива
        QString read_version = QString::fromUtf8(raw_data.constData() + version_start_offset, version_len);

        // 2. Затираем текстовый маркер версии прямо в физической памяти ОЗУ
        uint8_t *version_tail_ptr = reinterpret_cast<uint8_t *>(raw_data.data()) + version_start_offset;
        utils::erase_raw_bytes(version_tail_ptr, version_len);

        // 3. Отсекаем хвост: создаем новый QByteArray, содержащий только крипто-блок.
        // Метод .left() скопирует ровно version_start_offset байт, полностью отбросив зануленный хвост.
        QByteArray clean_crypto_data = raw_data.left(version_start_offset);

        // Полностью уничтожаем старый массив raw_data, чтобы он не висел в Heap
        utils::erase_bytes(raw_data);

        // 4. Проверка поддержки формата
        if (g_supported_as_version_1->contains(read_version)) {
            // Версия файла — авторитетный источник режима хэширования:
            // v3.00/v3.01 используют прежний (legacy) хэш, v3.02 — исправленный,
            // v4.00/v4.01 — новый движок.
            mHashMode = utils_global::hash_mode_from_label(read_version);
            mVersionLabel = read_version;

            // Передаем в do_decode гарантированно чистый массив, кратный 16 байтам (размер будет 284 байта)
            decoded_data_bytes = do_decode<1>(clean_crypto_data, mDec, mDecInner, mHashMode);
            decoded_data_bytes.detach();
            utils::erase_bytes(clean_crypto_data);

            if (decoded_data_bytes.isEmpty()) {
                return Loading_Errors::CRC_FAILURE;
            }
        } else {
            utils::erase_bytes(clean_crypto_data);
            return Loading_Errors::UNKNOWN_FORMAT;
        }
    } else {
        return file.exists() ? Loading_Errors::CANNOT_BE_OPENED : Loading_Errors::NEW_STORAGE;
    }

    if (decoded_data_bytes.isEmpty())
        return Loading_Errors::UNRECOGNIZED;

    // Отсекаем маркер конца сообщения
    const char end_byte = static_cast<char>(symbols::end_message.unicode()); // 0x03
    if (decoded_data_bytes.back() == end_byte) {
        decoded_data_bytes.resize(decoded_data_bytes.size() - 1);
    } else {
        utils::erase_bytes(decoded_data_bytes);
        return Loading_Errors::UNRECOGNIZED;
    }

    if (decoded_data_bytes.isEmpty()) {
        utils::erase_bytes(decoded_data_bytes);
        return Loading_Errors::OK;
    }

    const char col_byte = static_cast<char>(symbols::col_delimiter.unicode()); // 0x1F
    const char row_byte = static_cast<char>(symbols::row_delimiter.unicode()); // 0x1E
    const char empty_byte = static_cast<char>(symbols::empty_item.unicode());  // 0x08

    int current_row = 0;
    int current_col = 0;
    const int total_bytes_len = decoded_data_bytes.size();

    wr_table->insertRow(current_row);
    QByteArray accumulated_cell;

    for (int i = 0; i < total_bytes_len; ++i) {
        char ch = decoded_data_bytes.at(i);

        if (ch == col_byte || ch == row_byte) {
            if (current_col < wr_table->columnCount()) {
                QTableWidgetItem *item = nullptr;
                QString final_str = "";

                if (!accumulated_cell.isEmpty() && accumulated_cell.at(0) != empty_byte) {
                    final_str = QString::fromUtf8(accumulated_cell);
                }

                // ВНЕДРЕНИЕ: Для колонки паролей создаем специализированный CryptoTableItem
                if (current_col == constants::pswd_column_idx) {
                    item = new CryptoTableItem(final_str);
                } else {
                    item = new QTableWidgetItem(final_str);
                }

                wr_table->setItem(current_row, current_col, item);
                utils::erase_string(final_str);
            }

            utils::erase_bytes(accumulated_cell);

            if (ch == col_byte) {
                current_col++;
            } else if (ch == row_byte) {
                current_row++;
                current_col = 0;
                wr_table->insertRow(current_row);
            }
        } else {
            accumulated_cell.append(ch);
        }
    }

    if (current_col < wr_table->columnCount()) {
        QTableWidgetItem *item = nullptr;
        QString final_str = "";
        if (!accumulated_cell.isEmpty() && accumulated_cell.at(0) != empty_byte) {
            final_str = QString::fromUtf8(accumulated_cell);
        }
        // ВНЕДРЕНИЕ: Для колонки паролей создаем специализированный CryptoTableItem
        if (current_col == constants::pswd_column_idx) {
            item = new CryptoTableItem(final_str);
        } else {
            item = new QTableWidgetItem(final_str);
        }

        wr_table->setItem(current_row, current_col, item);
        utils::erase_string(final_str);
    }
    utils::erase_bytes(accumulated_cell);
    utils::erase_bytes(decoded_data_bytes);

    // Если база была успешно открыта и прочитана из основного файла,
    // синхронизируем скрытую копию, если она устарела или не была скопирована
    if (type == FileTypes::NORMAL) {
        SyncBackupStorage();
    }

    qDebug() << "Table has been successfully loaded!";
    return Loading_Errors::OK;
}

void StorageManager::RemoveTmpFile()
{
    QFile tmp_file(mStorageNameTmp);
    if (tmp_file.exists()) {
        tmp_file.remove();
    }
}

bool StorageManager::SyncBackupStorage()
{
    if (mStorageName.isEmpty() || mStorageNameBackUp.isEmpty()) {
        return false;
    }

    QFile orig_file(mStorageName);
    if (!orig_file.exists()) {
        return false;
    }

    QFile backup_file(mStorageNameBackUp);
    bool need_update = false;

    if (!backup_file.exists()) {
        need_update = true;
    } else if (orig_file.size() != backup_file.size()) {
        need_update = true;
    } else {
        // Если размеры совпадают, проверяем идентичность побайтово
        if (orig_file.open(QFile::ReadOnly) && backup_file.open(QFile::ReadOnly)) {
            constexpr qint64 CHUNK_SIZE = 4096;
            while (!orig_file.atEnd() && !backup_file.atEnd()) {
                QByteArray b1 = orig_file.read(CHUNK_SIZE);
                QByteArray b2 = backup_file.read(CHUNK_SIZE);
                if (b1 != b2) {
                    need_update = true;
                    break;
                }
            }
            orig_file.close();
            backup_file.close();
        } else {
            // Если не удалось открыть на чтение для сравнения, форсируем обновление
            need_update = true;
            if (orig_file.isOpen())
                orig_file.close();
            if (backup_file.isOpen())
                backup_file.close();
        }
    }

    if (!need_update) {
        return true;
    }

    // Читаем оригинал и записываем точную копию в скрытый бэкап
    if (!orig_file.open(QFile::ReadOnly)) {
        qDebug() << "SyncBackupStorage: Failed to read original file for backup.";
        return false;
    }
    QByteArray data = orig_file.readAll();
    orig_file.close();

    if (backup_file.open(QFile::WriteOnly)) {
        backup_file.write(data);
        backup_file.close();
        utils::erase_bytes(data);

#ifdef OS_Windows
        do_hidden(backup_file.fileName().toStdWString().data());
        restrict_file_access(mStorageNameBackUp);
#else
        backup_file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
        qDebug() << "Backup storage has been synchronized with the original.";
        return true;
    }

    utils::erase_bytes(data);
    qDebug() << "SyncBackupStorage: Failed to open backup file for writing.";
    return false;
}

bool StorageManager::FileIsExist() const
{
    const QFile file(mStorageName);
    return file.exists();
}

bool StorageManager::FileIsExist(const QString &name) const
{
    if (name.isEmpty())
        return false;
    const QFile file(storage_directory() + QLatin1Char('/') + name);
    return file.exists();
}

bool StorageManager::BackupFileIsExist(const QString &name) const
{
    if (name.isEmpty())
        return false;
    const QFile file(storage_directory() + QLatin1Char('/') + QLatin1Char('.') + name);
    return file.exists();
}

bool StorageManager::BackupFileIsExist() const
{
    const QFile backup_file(mStorageNameBackUp);
    return backup_file.exists();
}

bool StorageManager::TmpFileIsExist() const
{
    const QFile tmp_file(mStorageNameTmp);
    return tmp_file.exists();
}

bool StorageManager::AnyStorageExists() const
{
    // Имя хранилища — ровно 32 символа [0-9a-z]. Скрытая резервная копия
    // отличается только ведущей точкой, поэтому точку отбрасываем.
    const QDir dir(storage_directory());
    const QStringList entries = dir.entryList(QDir::Files | QDir::Hidden | QDir::System);
    for (const QString &entry : entries) {
        QString name = entry;
        if (name.startsWith(QLatin1Char('.')))
            name.remove(0, 1);
        if (name.size() != 32)
            continue;

        bool looks_like_storage = true;
        for (const QChar ch : name) {
            const bool ok = (ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
                            || (ch >= QLatin1Char('a') && ch <= QLatin1Char('z'));
            if (!ok) {
                looks_like_storage = false;
                break;
            }
        }
        if (looks_like_storage)
            return true;
    }
    return false;
}

bool StorageManager::WasUpdated() const
{
    return mWasUpdated;
}

bool StorageManager::IsSuccess() const
{
    return mEnc.gamma_gen->is_succes() && mDec.gamma_gen->is_succes() && mEncInner.gamma_gen->is_succes()
           && mDecInner.gamma_gen->is_succes();
}

bool StorageManager::IsTryToLoadFromTmp() const
{
    return mTryToLoadFromTmp;
}

void StorageManager::BeforeUpdate()
{
    mSetCounter = 0;
    mWasUpdated = false;
}

void StorageManager::AfterUpdate()
{
    assert(mSetCounter == 6); // Ожидаемое количество сеттеров.
    mWasUpdated = true;
}

void StorageManager::SetName(const QString &name)
{
    if (!name.isEmpty())
        mSetCounter++;

    if (name.isEmpty()) {
        mStorageName.clear();
        mStorageNameBackUp.clear();
        // Сбрасываем режим: следующее хранилище будет создано в актуальном формате.
        mHashMode = HashMode::V4;
        mVersionLabel = QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
        return;
    }

    const QString dir = storage_directory();
    mStorageName = dir + QLatin1Char('/') + name;
    mStorageNameBackUp = dir + QLatin1Char('/') + QLatin1Char('.') + name;
}

void StorageManager::SetHashMode(HashMode mode)
{
    mHashMode = mode;
}

HashMode StorageManager::GetHashMode() const
{
    return mHashMode;
}

bool StorageManager::IsV3Hash() const
{
    return is_v3(mHashMode);
}

void StorageManager::SetVersionLabel(const QString &label)
{
    mVersionLabel = label;
    if (mVersionLabel.startsWith(QLatin1Char(G_VERSION_PREFIX)))
        mVersionLabel.remove(0, 1);
}

QString StorageManager::VersionLabel() const
{
    return mVersionLabel;
}

QString StorageManager::ReadVersionLabel(const QString &name) const
{
    if (name.isEmpty())
        return {};

    const QString dir = storage_directory();
    QString path = dir + QLatin1Char('/') + name;
    if (!QFile::exists(path))
        path = dir + QLatin1Char('/') + QLatin1Char('.') + name;

    QFile file(path);
    if (!file.open(QFile::ReadOnly))
        return {};
    if (file.size() < 5)
        return {};
    if (!file.seek(file.size() - 5))
        return {};
    return QString::fromUtf8(file.read(5));
}

bool StorageManager::ConvertedBackupExists(const QString &name) const
{
    if (name.isEmpty())
        return false;

    // Имя хранилища состоит только из [0-9a-z], поэтому подстановочные
    // символы здесь безопасны.
    QDir dir(storage_directory());
    const QStringList filters{name + QStringLiteral(".*.bak")};
    return !dir.entryList(filters, QDir::Files | QDir::Hidden | QDir::System).isEmpty();
}

bool StorageManager::RenameStorage(const QString &new_name)
{
    if (new_name.isEmpty() || mStorageName.isEmpty())
        return false;

    const QString dir = storage_directory();
    const QString new_path = dir + QLatin1Char('/') + new_name;
    const QString new_backup = dir + QLatin1Char('/') + QLatin1Char('.') + new_name;

    if (new_path == mStorageName)
        return true; // уже называется так

    // Чужую базу не перезаписываем.
    if (QFile::exists(new_path) || QFile::exists(new_backup)) {
        qWarning() << "Rename skipped: target already exists" << new_path;
        return false;
    }

    const bool main_exists = QFile::exists(mStorageName);
    const bool backup_exists = QFile::exists(mStorageNameBackUp);
    if (!main_exists && !backup_exists)
        return false;

    bool main_moved = false;
    if (main_exists) {
        if (!QFile::rename(mStorageName, new_path))
            return false;
        main_moved = true;
    }
    if (backup_exists) {
        if (!QFile::rename(mStorageNameBackUp, new_backup)) {
            // Откат уже перенесённого основного файла: база должна остаться
            // целой под прежним именем.
            if (main_moved)
                QFile::rename(new_path, mStorageName);
            return false;
        }
    }

    mStorageName = new_path;
    mStorageNameBackUp = new_backup;
    if (!mStorageNameTmp.isEmpty())
        mStorageNameTmp = dir + QLatin1Char('/') + new_name + QStringLiteral(".tmp");
    return true;
}

bool StorageManager::ConvertToCurrentFormat(const QTableWidget *const table, std::shared_ptr<lfsr_rng::Generators> enc,
                                            std::shared_ptr<lfsr_rng::Generators> dec,
                                            std::shared_ptr<lfsr_rng::Generators> enc_inner,
                                            std::shared_ptr<lfsr_rng::Generators> dec_inner)
{
    if (!IsV3Hash() || mStorageName.isEmpty() || !table)
        return false;
    if (!enc || !dec || !enc_inner || !dec_inner)
        return false;

    const QString old_path = mStorageName;

    // Источник копии — основной файл, а если он утерян (база открыта из
    // скрытой резервной копии) — сама резервная копия.
    const bool main_existed = QFile::exists(old_path);
    const QString source_path = main_existed ? old_path : mStorageNameBackUp;
    if (source_path.isEmpty() || !QFile::exists(source_path)) {
        qWarning() << "Conversion skipped: no source file to convert";
        return false;
    }

    // Копия старого файла: страховка от недописанного файла (нет места,
    // обрыв) и возможность ручного отката на прежнюю версию.
    const QString rollback_path = old_path + QLatin1Char('.') + mVersionLabel + QStringLiteral(".bak");
    QFile::remove(rollback_path);
    if (!QFile::copy(source_path, rollback_path)) {
        // Без копии конвертировать нельзя: сбой записи оставит базу без
        // резервного варианта. Работаем дальше в старом формате.
        qWarning() << "Conversion skipped: cannot create rollback copy" << rollback_path;
        return false;
    }

    const HashMode old_mode = mHashMode;
    const QString old_version = mVersionLabel;
    auto old_enc = mEnc.gamma_gen;
    auto old_dec = mDec.gamma_gen;
    auto old_enc_inner = mEncInner.gamma_gen;
    auto old_dec_inner = mDecInner.gamma_gen;

    // Переключаемся на актуальный формат: новые ключи и метка текущей версии.
    // Имя файла сменится отдельно (RenameStorage) после успешной записи.
    mHashMode = HashMode::V4;
    mVersionLabel = QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
    mEnc.gamma_gen = std::move(enc);
    mDec.gamma_gen = std::move(dec);
    mEncInner.gamma_gen = std::move(enc_inner);
    mDecInner.gamma_gen = std::move(dec_inner);

    if (SaveToStorage(table))
        return true;

    // Откат: возвращаем режим, версию, ключи и прежнее содержимое файлов.
    mHashMode = old_mode;
    mVersionLabel = old_version;
    mEnc.gamma_gen = std::move(old_enc);
    mDec.gamma_gen = std::move(old_dec);
    mEncInner.gamma_gen = std::move(old_enc_inner);
    mDecInner.gamma_gen = std::move(old_dec_inner);

    if (main_existed) {
        QFile::remove(old_path);
        QFile::copy(rollback_path, old_path);
    } else {
        // Основного файла до конвертации не было — убираем недописанный.
        QFile::remove(old_path);
    }
    QFile::remove(mStorageNameBackUp);
    QFile::copy(rollback_path, mStorageNameBackUp);

    qWarning() << "Conversion failed, rolled back to" << old_version;
    return false;
}

void StorageManager::SetTmpName(const QString &name)
{
    if (!name.isEmpty())
        mSetCounter++;

    if (name.isEmpty()) {
        mStorageNameTmp.clear();
        return;
    }

    mStorageNameTmp = storage_directory() + QLatin1Char('/') + name + QStringLiteral(".tmp");
}

QString StorageManager::Name() const
{
    // Наружу отдаём только имя файла: полный путь нужен лишь для операций
    // с файлами внутри класса.
    return QFileInfo(mStorageName).fileName();
}

QString StorageManager::NameTmp() const
{
    return QFileInfo(mStorageNameTmp).fileName();
}

void StorageManager::SetTryToLoadFromTmp(bool value)
{
    mTryToLoadFromTmp = value;
}

void StorageManager::SetEncGammaGenerator(const std::shared_ptr<lfsr_rng::Generators> &generator)
{
    mSetCounter++;
    mEnc.gamma_gen = generator;
}

void StorageManager::SetDecGammaGenerator(const std::shared_ptr<lfsr_rng::Generators> &generator)
{
    mSetCounter++;
    mDec.gamma_gen = generator;
}

void StorageManager::SetEncInnerGammaGenerator(const std::shared_ptr<lfsr_rng::Generators> &generator)
{
    mSetCounter++;
    mEncInner.gamma_gen = generator;
}

void StorageManager::SetDecInnerGammaGenerator(const std::shared_ptr<lfsr_rng::Generators> &generator)
{
    mSetCounter++;
    mDecInner.gamma_gen = generator;
}
