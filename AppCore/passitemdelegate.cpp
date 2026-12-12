#include "passitemdelegate.h"
#include "constants.h"
#include "crypto_table_item.h"
#include "utils.h"
#include <QLineEdit>
#include <QToolTip>
#include <QHelpEvent>
#include <QAbstractItemView>
#include <QPainter>
#include <QTableWidget>

PassEditDelegate::PassEditDelegate(QObject *parent) : QStyledItemDelegate(parent) {}

namespace {
// Пароль в модели доступен только напрямую у CryptoTableItem: роль модели
// вернула бы QVariant, чья копия plaintext осталась бы в куче после
// уничтожения временного QVariant.
const CryptoTableItem *crypto_item_at(const QModelIndex &index)
{
    const auto *table = index.model() ? qobject_cast<const QTableWidget *>(index.model()->parent()) : nullptr;
    if (!table) {
        return nullptr;
    }
    return dynamic_cast<const CryptoTableItem *>(table->item(index.row(), index.column()));
}
} // namespace

// DisplayRole у CryptoTableItem уже содержит маску, поэтому отдельная
// подмена текста в делегате больше не нужна: базовый initStyleOption()
// получает только звёздочки.

void PassEditDelegate::paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const
{
    QVariant animData = index.data(roles::AnimationRole);
    QStyleOptionViewItem opt = option;

    // Сначала маскируем текст в звёздочки внутри opt.text
    initStyleOption(&opt, index);

    const QTableWidget *table = qobject_cast<const QTableWidget *>(option.widget);

    // Проверяем, выделена ли ячейка (активна ли она в таблице)
    bool isCellSelected =
        (table && table->currentIndex().row() == index.row() && table->currentIndex().column() == index.column());

    // Отключаем стандартный пунктир Qt, чтобы рисовать красивую сплошную рамку
    opt.state &= ~QStyle::State_HasFocus;

    painter->save();

    // 1. ОТРИСОВКА ФОНА (Анимация или Обычный)
    if (animData.isValid()) {
        QBrush bg = animData.value<QBrush>();
        painter->fillRect(option.rect, option.palette.base()); // Базовый белый/системный фон
        painter->fillRect(option.rect, bg); // Накладываем оранжевый градиент

        opt.state &= ~QStyle::State_Selected;
        opt.backgroundBrush = Qt::transparent;
    } else if (isCellSelected) {
        // Если анимации нет, но ячейка выбрана — классическая сплошная заливка выделения
        QColor selectColor = option.palette.color(QPalette::Highlight);
        painter->fillRect(option.rect, selectColor);

        opt.state &= ~QStyle::State_Selected;
        opt.backgroundBrush = Qt::transparent;
    }

    // 2. ОТРИСОВКА ВЫДЕЛЕНИЯ КЛИКОМ ПОВЕРХ АНИМАЦИИ
    if (isCellSelected) {
        // Подсвечиваем рамку ячейки фирменным цветом выделения ОС
        QColor highlightColor = option.palette.color(QPalette::Highlight);
        QPen prevPen = painter->pen();

        // Рисуем внутреннюю рамку толщиной 2 пикселя
        painter->setPen(QPen(highlightColor, 2, Qt::SolidLine));
        painter->drawRect(option.rect.adjusted(1, 1, -1, -1));
        painter->setPen(prevPen);

        // Меняем цвет текста (звёздочек) для контраста
        if (animData.isValid()) {
            // Если идет анимация, текст делаем темным/системным, чтобы он читался на оранжевом фоне
            opt.palette.setColor(QPalette::Text, option.palette.color(QPalette::Text));
        } else {
            // Если фона анимации нет и ячейка просто залита синим цветом выделения — текст белый
            opt.palette.setColor(QPalette::Text, Qt::white);
        }
    } else {
        // Обычное состояние текста (не выделено)
        opt.palette.setColor(QPalette::Text, opt.palette.color(QPalette::WindowText));
    }

    painter->restore();

    // Передаем opt с уже готовыми звёздочками и цветами в базовый отрисовщик Qt
    QStyledItemDelegate::paint(painter, opt, index);
}

QWidget *PassEditDelegate::createEditor(QWidget *parent, const QStyleOptionViewItem &option,
                                        const QModelIndex &index) const
{
    if (index.column() == constants::pswd_column_idx) {
        QLineEdit *editor = new QLineEdit(parent);
        editor->setEchoMode(QLineEdit::Password);
        return editor;
    }
    return QStyledItemDelegate::createEditor(parent, option, index);
}

void PassEditDelegate::setEditorData(QWidget *editor, const QModelIndex &index) const
{
    if (index.column() == constants::pswd_column_idx) {
        // Редактору нужен настоящий пароль; роль модели отдаёт только маску.
        QLineEdit *lineEdit = qobject_cast<QLineEdit *>(editor);
        const CryptoTableItem *crypto = crypto_item_at(index);
        if (lineEdit && crypto) {
            lineEdit->setText(crypto->secret());
        }
    } else {
        QStyledItemDelegate::setEditorData(editor, index);
    }
}

void PassEditDelegate::setModelData(QWidget *editor, QAbstractItemModel *model, const QModelIndex &index) const
{
    if (index.column() == constants::pswd_column_idx) {
        QLineEdit *lineEdit = qobject_cast<QLineEdit *>(editor);
        if (lineEdit) {
            // CryptoTableItem сам обновит секрет и уведомит модель.
            QString value = lineEdit->text();
            model->setData(index, value, Qt::EditRole);
            utils::erase_string(value);
        }
    } else {
        QStyledItemDelegate::setModelData(editor, model, index);
    }
}

bool PassEditDelegate::helpEvent(QHelpEvent *event, QAbstractItemView *view, const QStyleOptionViewItem &option,
                                 const QModelIndex &index)
{
    if (event && event->type() == QEvent::ToolTip && index.column() == constants::pswd_column_idx) {

        // Пароль в тултип не попадает: tooltip — это отдельное окно ОС,
        // он виден на скриншотах/записи экрана и доступен другим приложениям.
        // Показываем только подсказку, как получить значение.
        // DisplayRole здесь — маска; проверки на пустоту достаточно.
        if (!index.data(Qt::DisplayRole).toString().isEmpty()) {
            QWidget *viewport = view ? view->viewport() : nullptr;
            QToolTip::showText(event->globalPos(),
                               tr("Пароль скрыт. Скопируйте его через «Копировать ячейку» (Ctrl+C) "
                                  "или откройте «Показать пароль»."),
                               viewport);
            return true;
        }
    }
    return QStyledItemDelegate::helpEvent(event, view, option, index);
}
