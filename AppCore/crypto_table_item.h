#pragma once

#include <QTableWidgetItem>

class CryptoTableItem : public QTableWidgetItem
{
public:
    explicit CryptoTableItem(const QString &text = "");

    ~CryptoTableItem() override;

    // Переопределяем метод чтения данных
    QVariant data(int role) const override;

    // Переопределяем метод записи данных (например, при редактировании пользователем)
    void setData(int role, const QVariant &value) override;

    // ОБЯЗАТЕЛЬНО ДЛЯ СОРТИРОВКИ И КОПИРОВАНИЯ ЯЧЕЕК QT:
    QTableWidgetItem *clone() const override;

    // Прямой доступ к секрету для сохранения, копирования, показа и редактора.
    // Возвращает ссылку: копию в QString создаёт только вызывающий код и сам
    // её затирает. Через QVariant (роли модели) секрет не отдаётся — там копия
    // осталась бы в куче после уничтожения QVariant.
    const QString &secret() const { return m_secretData; }
    bool secretIsEmpty() const { return m_secretData.isEmpty(); }

private:
    QString m_secretData; // Наше изолированное хранилище пароля в куче

    void setSecretText(const QString &text);
};
