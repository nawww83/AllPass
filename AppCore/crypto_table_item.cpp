#include "crypto_table_item.h"
#include "utils.h"

CryptoTableItem::CryptoTableItem(const QString &text) : QTableWidgetItem()
{
    // Сразу безопасно записываем текст
    setSecretText(text);
}

CryptoTableItem::~CryptoTableItem()
{
    // Принудительно затираем секретные данные при удалении строки/ячейки
    utils::erase_string(m_secretData);
}

QVariant CryptoTableItem::data(int role) const
{
    if (role == Qt::DisplayRole || role == Qt::EditRole) {
        // Наружу — только маска. Реальный пароль остаётся в m_secretData
        // и доступен исключительно через SecretRole/secret().
        return QVariant(QString(m_secretData.size(), QChar('*')));
    }
    if (role == SecretRole) {
        // Возвращаем отсоединённую копию: вызывающий код обязан затереть её
        // после использования, но не сможет повредить сам айтем.
        QString returnStr = m_secretData;
        returnStr.detach();
        return QVariant(returnStr);
    }
    return QTableWidgetItem::data(role);
}

void CryptoTableItem::setData(int role, const QVariant &value)
{
    // DisplayRole тоже направляем в секрет: стандартный путь Qt
    // (setText/setData(DisplayRole)) не должен складывать plaintext
    // в базовый QTableWidgetItem, откуда он утёк бы наружу.
    if (role == Qt::DisplayRole || role == Qt::EditRole || role == SecretRole) {
        QString newText = value.toString();

        // То же значение — не изменение: Qt в этом случае тоже молчит.
        if (newText == m_secretData) {
            utils::erase_string(newText);
            return;
        }

        setSecretText(newText);
        utils::erase_string(newText);

        // QTableWidget узнаёт об изменении ячейки только через
        // QTableModel::itemChanged(), который вызывает базовый
        // QTableWidgetItem::setData(). Пароль в базовом классе хранить
        // нельзя, поэтому уведомляем модель, не трогая данные: повторная
        // установка тех же флагов всегда порождает itemChanged().
        if (tableWidget()) {
            QTableWidgetItem::setFlags(flags());
        }
        return;
    }
    QTableWidgetItem::setData(role, value);
}

QTableWidgetItem *CryptoTableItem::clone() const
{
    // Создаем новый защищенный элемент с копией наших данных
    return new CryptoTableItem(m_secretData);
}

void CryptoTableItem::setSecretText(const QString &text)
{
    // Старый секрет затираем перед перезаписью
    utils::erase_string(m_secretData);

    m_secretData = text;
    // КРИТИЧЕСКИЙ БАРЬЕР: Разом, намертво изолируем память пароля в куче ячейки
    m_secretData.detach();
}
