// Smoke-тест безопасности AllPass: затирание секретов, SecureByteArray,
// PIN-сессия, хэши мастер-фразы, правила версий и роли таблицы.
//
// Тест не требует GUI: платформа offscreen выставляется до QApplication.
// Запуск: ctest --test-dir <build> --output-on-failure

#include <QApplication>
#include <QString>
#include <QTableWidget>

// assert отключён в Release-сборках (NDEBUG), а тест должен проверять
// инварианты в любой конфигурации.
#ifdef NDEBUG
    #undef NDEBUG
#endif
#include <cassert>
#include <cstdio>

#include "collatz_cipher.h"
#include "crypto_table_item.h"
#include "global_data.h"
#include "passitemdelegate.h"
#include "utils.h"
#include "utils_global.h"
#include "version.h"

#include <QLineEdit>

namespace {

void test_erase_helpers()
{
    QByteArray b;
    b.reserve(64);
    b.append("0123456789abcdef");
    utils::erase_bytes_tail(b, 5);
    assert(b == QByteArray("01234"));
    assert(b.size() == 5);

    // keep == 0 и keep >= size не должны ничего ломать.
    utils::erase_bytes_tail(b, 0);
    assert(b.isEmpty());

    QByteArray full("abc");
    utils::erase_bytes_tail(full, 100);
    assert(full == QByteArray("abc"));

    utils::erase_bytes(b);
    assert(b.isEmpty());

    QString s = QStringLiteral("0123456789");
    utils::erase_string_tail(s, 4);
    assert(s == QStringLiteral("0123"));

    utils::erase_string_tail(s, 0);
    assert(s.isEmpty());

    QString full_s = QStringLiteral("xyz");
    utils::erase_string_tail(full_s, 99);
    assert(full_s == QStringLiteral("xyz"));

    utils::erase_string(s);
    assert(s.isEmpty());
}

void test_pin_code()
{
    PinCode p;
    assert(p.length() == 0);

    p.mPinCode = {1, 2, 3, 4, 5};
    assert(p.length() == 5);

    // Копия должна быть независимой и корректной.
    PinCode copy = p;
    assert(copy.length() == 5);

    QByteArray numeric;
    copy.to_numeric_bytes(numeric);
    assert(numeric == QByteArray("12345"));
    utils::erase_bytes(numeric);

    // Защищённое представление того же PIN-кода.
    security::SecureByteArray secure = copy.to_secure_bytes();
    assert(secure.size() == 5);
    assert(secure.view() == QByteArrayView("12345"));

    p.clear();
    assert(p.length() == 0);

    // Проверяем ветку "пустая ячейка" -> '0'.
    PinCode partial;
    partial.mPinCode = {7, -1, 3, -1, 9};
    QByteArray bytes;
    partial.to_numeric_bytes(bytes);
    assert(bytes == QByteArray("70309"));
    utils::erase_bytes(bytes);

    security::SecureByteArray partial_secure = partial.to_secure_bytes();
    assert(partial_secure.view() == QByteArrayView("70309"));
}

void test_secure_byte_array()
{
    // takeFrom(QByteArray&): источник очищается.
    QByteArray raw("secret-bytes");
    security::SecureByteArray a = security::SecureByteArray::takeFrom(raw);
    assert(raw.isEmpty());
    assert(a.size() == 12);
    assert(a.view() == QByteArrayView("secret-bytes"));

    // takeFrom(QString&): источник очищается.
    QString phrase = QStringLiteral("master-phrase");
    security::SecureByteArray b = security::SecureByteArray::takeFrom(phrase);
    assert(phrase.isEmpty());
    assert(b.size() == 13);
    assert(b.view() == QByteArrayView("master-phrase"));

    // Сравнение без копий и self-append.
    assert(a.equals(QByteArrayView("secret-bytes")));
    assert(!a.equals(QByteArrayView("secret-byte")));
    assert(!a.equals(b.view()));

    a.append(a.view());
    assert(a.size() == 24);
    assert(a.equals(QByteArrayView("secret-bytessecret-bytes")));

    // truncate затирает хвост и уменьшает размер.
    a.truncate(6);
    assert(a.size() == 6);
    assert(a.view() == QByteArrayView("secret"));

    // move + wipeAndClear.
    security::SecureByteArray c = std::move(a);
    assert(c.view() == QByteArrayView("secret"));
    c.wipeAndClear();
    assert(c.isEmpty());

    // Перевыделение пула: allocator затирает старые блоки.
    security::SecureByteArray grown;
    for (int i = 0; i < 10000; ++i) {
        const char ch = static_cast<char>('a' + (i % 26));
        grown.append(QByteArrayView(&ch, 1));
    }
    assert(grown.size() == 10000);
    grown.truncate(0);
    assert(grown.isEmpty());
}

void test_password_buffer_lifetime()
{
    {
        PasswordBuffer buffer;
        // Несколько перевыделений подряд: старые блоки должны затираться
        // аллокатором. Проверяем, что контейнер вообще корректно работает.
        for (int i = 0; i < 4096; ++i) {
            buffer.mPasswords.push_back(static_cast<lfsr8::u64>(i * 0x9E3779B97F4A7C15ULL));
        }
        assert(buffer.mPasswords.size() == 4096);
        // pop_back + деструктор: данные больше не нужны.
        while (!buffer.mPasswords.empty()) {
            buffer.mPasswords.pop_back();
        }
    }
    assert(true);
}

void test_pin_session_and_phrase_hashes()
{
    // Полный сеансовый цикл PIN: установка -> проверка -> расшифровка.
    PinCode pin;
    pin.mPinCode = {1, 2, 3, 4, 5};
    utils_global::set_global_pin(pin);
    assert(!password::hashed_pin_verify.isEmpty());
    assert(!password::encrypted_raw_pin.isEmpty());
    assert(utils_global::check_pin(pin));

    PinCode wrong;
    wrong.mPinCode = {5, 4, 3, 2, 1};
    assert(!utils_global::check_pin(wrong));

    security::SecureByteArray decrypted = utils_global::get_global_pin_decrypted();
    assert(decrypted.view() == QByteArrayView("12345"));

    // Хэши мастер-фразы из QByteArray и из SecureByteArray должны совпадать:
    // контейнер не должен менять ни байты, ни порядок.
    const QByteArray phrase("master phrase");
    security::SecureByteArray secure_phrase{QByteArrayView(phrase)};

    for (HashMode mode : {HashMode::V5, HashMode::V4}) {
        auto s1 = utils_global::gen_hash_for_storage(QByteArrayView(phrase), mode);
        auto s2 = utils_global::gen_hash_for_storage(secure_phrase.view(), mode);
        assert(s1.first == s2.first && s1.second == s2.second);

        auto e1 = utils_global::gen_hash_for_encryption(QByteArrayView(phrase), mode);
        auto e2 = utils_global::gen_hash_for_encryption(secure_phrase.view(), mode);
        assert(e1.first == e2.first && e1.second == e2.second);

        auto i1 = utils_global::gen_hash_for_inner_encryption(QByteArrayView(phrase), mode);
        auto i2 = utils_global::gen_hash_for_inner_encryption(secure_phrase.view(), mode);
        assert(i1.first == i2.first && i1.second == i2.second);

        utils::clear_lfsr_hash(s1);
        utils::clear_lfsr_hash(s2);
        utils::clear_lfsr_hash(e1);
        utils::clear_lfsr_hash(e2);
        utils::clear_lfsr_hash(i1);
        utils::clear_lfsr_hash(i2);
    }

    password::hashed_pin_verify.clear();
    password::encrypted_raw_pin.clear();
    utils_global::clear_pin_session();
}

void test_pin_lockout()
{
    PinCode pin;
    pin.mPinCode = {1, 2, 3, 4, 5};
    utils_global::set_global_pin(pin);
    assert(utils_global::pin_attempts_left() == constants::pin_max_attempts);
    assert(utils_global::pin_lockout_remaining_sec() == 0);

    PinCode wrong;
    wrong.mPinCode = {9, 9, 9, 9, 9};
    for (int i = 0; i < constants::pin_max_attempts; ++i) {
        assert(!utils_global::check_pin(wrong));
    }

    // Порог достигнут: включается пауза, и верный PIN её не обходит.
    assert(utils_global::pin_lockout_remaining_sec() > 0);
    assert(utils_global::pin_attempts_left() == 0);
    assert(!utils_global::check_pin(pin));

    // Новая сессия сбрасывает блокировку.
    utils_global::set_global_pin(pin);
    assert(utils_global::pin_lockout_remaining_sec() == 0);
    assert(utils_global::pin_attempts_left() == constants::pin_max_attempts);

    // Успешная проверка тоже сбрасывает счётчик.
    assert(!utils_global::check_pin(wrong));
    assert(utils_global::pin_attempts_left() == constants::pin_max_attempts - 1);
    assert(utils_global::check_pin(pin));
    assert(utils_global::pin_attempts_left() == constants::pin_max_attempts);

    utils_global::clear_pin_session();
    assert(utils_global::pin_lockout_remaining_sec() == 0);
}

void test_version_rules()
{
    // Текущая версия берётся из constants.h и нигде в тесте не дублируется.
    const QString current = version::current_label();
    assert(version::is_v5_label(current));
    assert(version::is_supported_label(current));
    assert(utils_global::version_label_for_mode(HashMode::V5) == current);
    assert(utils_global::version_label_for_mode(HashMode::V4) == QStringLiteral("v4.03"));

    // Любая минорная v5.* — один актуальный формат.
    for (const char *label : {"v5.00", "v5.01", "v5.10", "v5.99"}) {
        assert(version::is_v5_label(QString::fromLatin1(label)));
        assert(version::is_supported_label(QString::fromLatin1(label)));
        assert(utils_global::is_known_version_label(QString::fromLatin1(label)));
        assert(utils_global::hash_mode_from_label(QString::fromLatin1(label)) == HashMode::V5);
    }

    // Любая минорная v4.* — один прежний формат; читается и конвертируется в v5.
    for (const char *label : {"v4.00", "v4.01", "v4.02", "v4.10", "v4.99"}) {
        assert(version::is_v4_label(QString::fromLatin1(label)));
        assert(version::is_supported_label(QString::fromLatin1(label)));
        assert(utils_global::is_known_version_label(QString::fromLatin1(label)));
        assert(utils_global::hash_mode_from_label(QString::fromLatin1(label)) == HashMode::V4);
    }

    // Легаси v3 больше не поддерживается.
    for (const char *label : {"v3.00", "v3.01", "v3.02", "v3.03"}) {
        assert(!version::is_supported_label(QString::fromLatin1(label)));
    }

    // Мусор не считается известной меткой.
    for (const char *label : {"", "v4.", "v4.1a", "v4", "v5.", "v5.0a", "v5", "4.02"}) {
        assert(!version::is_supported_label(QString::fromLatin1(label)));
    }
}

void test_generators_lifetime()
{
    // Без seed(): проверяем конструктор/clear()/деструктор, не тратя время
    // на дорогой поиск периодов.
    lfsr_rng::Generators g;
    assert(!g.is_succes());
    g.clear();
}

void test_collatz_pin_roundtrip()
{
    const QByteArray key(32, 'k');

    for (const QByteArray &pin :
         {QByteArray("12345"), QByteArray("00000"), QByteArray("9876543210"), QByteArray("abcXYZ")}) {
        QByteArray src = pin;
        const QString encrypted = CollatzCipher256::encrypt(src, key);
        QByteArray decrypted = CollatzCipher256::decrypt(encrypted, key);
        assert(decrypted == src);
        utils::erase_bytes(decrypted);
        utils::erase_bytes(src);

        // Перегрузка для защищённого представления должна давать тот же
        // результат, что и обычная.
        const QString encrypted_view = CollatzCipher256::encrypt(QByteArrayView(pin), key);
        assert(encrypted_view == encrypted);
    }
}

void test_crypto_table_item_roles()
{
    CryptoTableItem item(QStringLiteral("S3cret!"));
    assert(item.data(Qt::DisplayRole).toString() == QStringLiteral("*******"));
    assert(item.data(Qt::EditRole).toString() == QStringLiteral("*******"));
    assert(item.text() == QStringLiteral("*******"));
    assert(item.secret() == QStringLiteral("S3cret!"));
    assert(!item.secretIsEmpty());

    // Запись через EditRole обновляет секрет, но наружу отдаёт маску.
    item.setData(Qt::EditRole, QStringLiteral("newpass"));
    assert(item.secret() == QStringLiteral("newpass"));
    assert(item.data(Qt::DisplayRole).toString() == QStringLiteral("*******"));

    // Запись через DisplayRole не должна складывать plaintext в базовый item.
    item.setData(Qt::DisplayRole, QStringLiteral("viaDisplay"));
    assert(item.secret() == QStringLiteral("viaDisplay"));
    assert(item.text() == QStringLiteral("**********"));

    // Повторная установка того же значения не должна менять секрет/падать.
    item.setData(Qt::EditRole, QStringLiteral("viaDisplay"));
    assert(item.secret() == QStringLiteral("viaDisplay"));

    QTableWidgetItem *clone = item.clone();
    auto *crypto_clone = dynamic_cast<CryptoTableItem *>(clone);
    assert(crypto_clone != nullptr);
    assert(crypto_clone->secret() == QStringLiteral("viaDisplay"));
    assert(crypto_clone->data(Qt::DisplayRole).toString() == QStringLiteral("**********"));
    delete clone;
}

void test_table_model_roles()
{
    QTableWidget table(1, 4);
    table.setItem(0, constants::pswd_column_idx, new CryptoTableItem(QStringLiteral("abc")));

    const QModelIndex index = table.model()->index(0, constants::pswd_column_idx);
    assert(index.data(Qt::DisplayRole).toString() == QStringLiteral("***"));

    // Plaintext доступен только через secret(), не через роли модели.
    auto *crypto = dynamic_cast<CryptoTableItem *>(table.item(0, constants::pswd_column_idx));
    assert(crypto != nullptr);
    assert(crypto->secret() == QStringLiteral("abc"));

    // Так работает PassEditDelegate::setModelData.
    table.model()->setData(index, QStringLiteral("xyz"), Qt::EditRole);
    assert(table.item(0, constants::pswd_column_idx)->data(Qt::DisplayRole).toString() == QStringLiteral("***"));
    assert(crypto->secret() == QStringLiteral("xyz"));
}

void test_delegate_editor_gets_secret()
{
    QTableWidget table(1, 4);
    table.setItem(0, constants::pswd_column_idx, new CryptoTableItem(QStringLiteral("p@ss")));

    const QModelIndex index = table.model()->index(0, constants::pswd_column_idx);
    PassEditDelegate delegate;
    QLineEdit editor;
    delegate.setEditorData(&editor, index);

    // Plaintext приходит из secret(), а не из роли модели.
    assert(editor.text() == QStringLiteral("p@ss"));

    editor.clear();
}

} // namespace

int main(int argc, char *argv[])
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);

    test_erase_helpers();
    test_pin_code();
    test_secure_byte_array();
    test_password_buffer_lifetime();
    test_version_rules();
    test_pin_session_and_phrase_hashes();
    test_pin_lockout();
    test_generators_lifetime();
    test_collatz_pin_roundtrip();
    test_crypto_table_item_roles();
    test_table_model_roles();
    test_delegate_editor_gets_secret();

    std::puts("allpass security smoke: OK");
    return 0;
}
