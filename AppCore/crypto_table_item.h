#pragma once

#include <QTableWidgetItem>

class CryptoTableItem : public QTableWidgetItem
{
public:
    // Роль для внутреннего доступа к секрету. DisplayRole/EditRole намеренно
    // отдают только маску, чтобы пароль не попадал в QAccessible/UI Automation,
    // mimeData и другие стандартные потребители модели.
    static constexpr int SecretRole = Qt::UserRole + 101;

    explicit CryptoTableItem(const QString &text = "");

    ~CryptoTableItem() override;

    // Переопределяем метод чтения данных
    QVariant data(int role) const override;

    // Переопределяем метод записи данных (например, при редактировании пользователем)
    void setData(int role, const QVariant &value) override;

    // ОБЯЗАТЕЛЬНО ДЛЯ СОРТИРОВКИ И КОПИРОВАНИЯ ЯЧЕЕК QT:
    QTableWidgetItem *clone() const override;

    // Прямой доступ к секрету для сохранения, копирования, показа и редактора.
    // Возвращает ссылку, чтобы не создавать лишнюю копию plaintext.
    const QString &secret() const { return m_secretData; }
    bool secretIsEmpty() const { return m_secretData.isEmpty(); }

private:
    QString m_secretData; // Наше изолированное хранилище пароля в куче

    void setSecretText(const QString &text);
};
