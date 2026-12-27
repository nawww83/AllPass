/**
 * @author nawww83@gmail.com
 */

#include "widget.h"

#include <memory>
#include <random>

#include <QClipboard>
#include <QCollator>
#include <QContextMenuEvent>
#include <QDate>
#include <QDialog>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHash>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QSet>
#include <QMenu>
#include <QMessageBox>
#include <QPersistentModelIndex>
#include <QPixmap>
#include <QPushButton>
#include <QScopedValueRollback>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

#include "AppCore/ui_widget.h"

#include "crypto_table_item.h"
#include "passitemdelegate.h"
#include "storagemanager.h"
#include "usbstorages.h"
#include "utils_global.h"
#include "version.h"

#ifdef Q_OS_WIN
    #define WIN32_LEAN_AND_MEAN
    #define NOMINMAX
    #include <windows.h>
#elif defined(Q_OS_LINUX) && defined(ALLPASS_HAVE_X11)
    #include <X11/XKBlib.h>
    // Xlib определяет KeyPress/KeyRelease и другие макросы с теми же именами,
    // что и элементы QEvent::Type, — из-за этого ломается разбор QEvent::KeyPress.
    // Убираем макросы сразу после подключения заголовка X11.
    #undef KeyPress
    #undef KeyRelease
    #undef ButtonPress
    #undef ButtonRelease
    #undef FocusIn
    #undef FocusOut
#endif

static int g_current_password_len;
static int g_new_storage_with_transfer_mode = false;
static int g_table_is_loading = false;
static int g_use_usb_token = false;
Q_GLOBAL_STATIC(QVector<UsbToken>, g_usb_hashes);
Q_GLOBAL_STATIC(StorageManager, storage_manager);

namespace {
// Владелец пароля для таймера буфера обмена: затирает строку, даже если
// таймер удалён раньше срока (новое копирование, закрытие окна).
struct SecretStringDeleter
{
    void operator()(QString *s) const
    {
        if (s) {
            utils::erase_string(*s);
            delete s;
        }
    }
};

const CryptoTableItem *as_crypto_item(const QTableWidgetItem *item)
{
    return dynamic_cast<const CryptoTableItem *>(item);
}

// Сериализация полезной нагрузки USB-ключа: три хэша + UTF-8 имя + SHA-256.
QByteArray build_usb_key_payload(const lfsr_hash::u128 &hash_storage, const lfsr_hash::u128 &hash_enc,
                                 const lfsr_hash::u128 &hash_inner, const QString &key_name)
{
    QByteArray tmp4 = key_name.toUtf8();
    QByteArray data;
    data.reserve(3 * sizeof(lfsr_hash::u128) + tmp4.size() + 32);
    data.append(utils::lfsr_hash_to_bytes(hash_storage));
    data.append(utils::lfsr_hash_to_bytes(hash_enc));
    data.append(utils::lfsr_hash_to_bytes(hash_inner));
    data.append(tmp4);
    utils::erase_bytes(tmp4);
    data.append(QCryptographicHash::hash(data, QCryptographicHash::Sha256));
    return data;
}

// Предложение заменить устаревший USB-ключ. Возвращает true, если
// пользователь выбрал установку нового ключа с удалением старого.
bool ask_replace_stale_usb_key(const QString &reason)
{
    QMessageBox mb(QMessageBox::Question, QObject::tr("USB-ключ устарел"),
                   reason
                       + QObject::tr("\n\nУстановить новый USB-ключ и удалить старый?\n"
                                     "Для этого потребуется ввести мастер-фразу."));
    QPushButton *replace_button =
        mb.addButton(QObject::tr("Установить новый и удалить старый"), QMessageBox::AcceptRole);
    QPushButton *later_button = mb.addButton(QObject::tr("Позже"), QMessageBox::RejectRole);
    mb.setDefaultButton(later_button);
    later_button->setFocus();
    mb.exec();
    return mb.clickedButton() == replace_button;
}
} // namespace

QString current_keyboard_layout_code()
{
#ifdef Q_OS_WIN
    // GetKeyboardLayout(0) — активная раскладка текущего потока, т.е. окна
    // в фокусе (нашего диалога). Меняется при Alt+Shift / Win+Space.
    const HKL hkl = GetKeyboardLayout(0);
    const LANGID lang_id = static_cast<LANGID>(reinterpret_cast<DWORD_PTR>(hkl) & 0xFFFFu);
    wchar_t code[16]{};
    if (GetLocaleInfoW(MAKELCID(lang_id, SORT_DEFAULT), LOCALE_SISO639LANGNAME, code, 16) > 0) {
        return QString::fromWCharArray(code).toUpper();
    }
#elif defined(Q_OS_LINUX) && defined(ALLPASS_HAVE_X11)
    // На X11 Qt не сообщает активную раскладку (QInputMethod::locale()
    // возвращает локаль системы, а не группу клавиатуры), поэтому спрашиваем
    // напрямую у XKB. Соединение с X-сервером открываем один раз.
    static Display *display = XOpenDisplay(nullptr);
    if (!display) {
        return {};
    }

    // Набор раскладок меняется редко, поэтому список названий перечитываем
    // не чаще раза в 2 секунды. Активную группу запрашиваем при каждом
    // вызове — это дешёвый запрос состояния.
    static QStringList layout_codes;
    static QStringList layout_names;
    static int layout_named_groups = 0;
    static QElapsedTimer layout_info_age;
    constexpr qint64 kLayoutInfoTtlMs = 2000;

    if (!layout_info_age.isValid() || layout_info_age.elapsed() > kLayoutInfoTtlMs) {
        layout_codes.clear();
        layout_names.clear();
        layout_named_groups = 0;

        XkbDescRec *desc = XkbAllocKeyboard();
        if (desc) {
            desc->dpy = display;
            if (XkbGetNames(display, XkbSymbolsNameMask | XkbGroupNamesMask, desc) == Success && desc->names) {
                if (desc->names->symbols) {
                    char *symbols = XGetAtomName(display, desc->names->symbols);
                    if (symbols) {
                        // Пример: "pc+us+ru:2+inet(evdev)+group(alt_shift_toggle)".
                        // Раскладки — компоненты без параметров в скобках;
                        // "pc" и "inet" в группы не входят. Суффикс ":2" —
                        // номер варианта раскладки, для кода он не нужен.
                        const QStringList components =
                            QString::fromLatin1(symbols).split(QLatin1Char('+'), Qt::SkipEmptyParts);
                        for (const QString &component : components) {
                            if (component.contains(QLatin1Char('(')) || component == QLatin1String("pc")
                                || component == QLatin1String("inet")) {
                                continue;
                            }
                            layout_codes << component.section(QLatin1Char(':'), 0, 0).toUpper();
                        }
                        XFree(symbols);
                    }
                }
                // Читаемые имена групп — запасной вариант, если разобрать
                // symbols не удалось (нестандартная конфигурация). Пустые
                // имена сохраняем, чтобы индекс группы не смещался.
                for (int group = 0; group < XkbNumKbdGroups; ++group) {
                    const Atom atom = desc->names->groups[group];
                    QString name;
                    if (atom) {
                        char *raw_name = XGetAtomName(display, atom);
                        if (raw_name) {
                            name = QString::fromLocal8Bit(raw_name);
                            XFree(raw_name);
                        }
                    }
                    if (!name.isEmpty()) {
                        ++layout_named_groups;
                    }
                    layout_names << name;
                }
            }
            XkbFreeKeyboard(desc, XkbAllComponentsMask, True);
        }
        layout_info_age.start();
    }

    XkbStateRec state{};
    if (XkbGetState(display, XkbUseCoreKbd, &state) != Success) {
        return {};
    }
    const int group = static_cast<int>(state.group);
    // Порядок групп совпадает с порядком раскладок в symbols. Кодам доверяем,
    // только если их число совпадает с числом именованных групп.
    const bool codes_are_consistent =
        layout_codes.isEmpty() || layout_named_groups == 0 || layout_codes.size() == layout_named_groups;
    if (codes_are_consistent && group < layout_codes.size() && !layout_codes.at(group).isEmpty()) {
        return layout_codes.at(group);
    }
    if (group < layout_names.size() && !layout_names.at(group).isEmpty()) {
        return layout_names.at(group);
    }
    if (group < layout_codes.size()) {
        return layout_codes.at(group);
    }
#endif
    return {};
}

/**
 * @brief Создавать перед массовым обновлением таблицы.
 * Запрещает автоматическую реакцию на изменение содержимого ячеек.
 */
class TableLoadingRAII
{
public:
    explicit TableLoadingRAII() noexcept { g_table_is_loading = true; };
    ~TableLoadingRAII() { g_table_is_loading = false; };
};

namespace {
namespace pointers {
    QTableWidgetItem *selected_context_table_item = nullptr;
}
}

enum class ExitAction {
    SaveAndExit,
    DiscardAndExit,
    Cancel
};

static ExitAction before_exit_message_box(const QString &title, const QString &question)
{
    QMessageBox mb(QMessageBox::Question, title, question);

    // Использование правильных ролей для кнопок
    QPushButton *saveButton = mb.addButton(QObject::tr("Да (сохранить)"), QMessageBox::AcceptRole);
    QPushButton *discardButton = mb.addButton(QObject::tr("Нет (не сохранять)"), QMessageBox::DestructiveRole);

    mb.addButton(QObject::tr("Отмена"), QMessageBox::RejectRole);

    // Устанавливаем кнопку по умолчанию (на неё будет реагировать Enter)
    mb.setDefaultButton(saveButton);
    saveButton->setFocus();

    mb.exec();

    // Проверяем, какая кнопка была нажата
    if (mb.clickedButton() == saveButton) {
        return ExitAction::SaveAndExit;
    }
    if (mb.clickedButton() == discardButton) {
        return ExitAction::DiscardAndExit;
    }

    // Если нажата кнопка «Отмена», закрыт крестик или нажат Esc
    return ExitAction::Cancel;
}

static bool question_message_box(const QString &title, const QString &question)
{
    QMessageBox mb(QMessageBox::Question, title, question);

    QPushButton *yes_button = mb.addButton(QObject::tr("Да"), QMessageBox::DestructiveRole);
    QPushButton *no_button = mb.addButton(QObject::tr("Нет"), QMessageBox::AcceptRole);

    mb.setDefaultButton(no_button);
    no_button->setFocus();

    mb.exec();
    return mb.clickedButton() == yes_button;
}

static void information_message_box(const QString &title, const QString &message)
{
    QMessageBox mb(QMessageBox::Information, title, message);
    mb.exec();
}

static void warning_message_box(const QString &title, const QString &message)
{
    QMessageBox mb(QMessageBox::Warning, title, message);
    mb.exec();
}

static void critical_message_box(const QString &title, const QString &message)
{
    QMessageBox mb(QMessageBox::Critical, title, message);
    mb.exec();
}

// Запрос отображаемого имени USB-ключа. Пустая строка — пользователь отменил
// ввод или не задал имя. Имя хранится в токене как есть, поэтому длина
// ограничивается только полем ввода (без скрытого обрезания).
static QString ask_usb_key_name(QWidget *parent, const QString &default_name)
{
    constexpr int max_name_len = constants::key_name_max_len;
    QInputDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Имя USB-ключа"));
    dialog.setLabelText(QObject::tr("Введите имя ключа (не более %1 символов):").arg(max_name_len));
    dialog.setInputMode(QInputDialog::TextInput);
    dialog.setTextValue(default_name.isEmpty() ? QObject::tr("Дефолтный ключ") : default_name);
    if (auto *edit = dialog.findChild<QLineEdit *>())
        edit->setMaxLength(max_name_len);
    if (dialog.exec() != QDialog::Accepted)
        return {};

    const QString key_name = dialog.textValue();
    if (key_name.isEmpty()) {
        critical_message_box(QObject::tr("Ошибка имени ключа"), QObject::tr("Не задано имя ключа."));
        return {};
    }
    return key_name;
}

// Сообщение после неудачной проверки PIN: либо сколько попыток осталось,
// либо сколько ждать до снятия блокировки после серии ошибок.
static void show_pin_failure(const QString &suffix = QString())
{
    QString text;
    const int lock_left = utils_global::pin_lockout_remaining_sec();
    if (lock_left > 0) {
        text = QString::fromUtf8("Слишком много неверных попыток. Повторите через %1 с.").arg(lock_left);
    } else {
        const int attempts_left = utils_global::pin_attempts_left();
        text = attempts_left > 0
                   ? QString::fromUtf8("Введен неверный пин-код. Осталось попыток: %1.").arg(attempts_left)
                   : QString::fromUtf8("Введен неверный пин-код.");
    }
    if (!suffix.isEmpty()) {
        text += QLatin1Char(' ') + suffix;
    }
    warning_message_box(QString(), text);
}

// Очистить содержимое таблицы, сохраняя ее структуру.
static void clear_table(QTableWidget *widget)
{
    // Элементы сейчас будут удалены — висячий указатель на них недопустим.
    pointers::selected_context_table_item = nullptr;

    TableLoadingRAII lock;
    widget->clearContents();
    while (widget->rowCount() > 0)
        widget->removeRow(0);
}

// Подсветить пароль если просрочен; вернуть в дефолтное значение цвета, если нет.
static void highlight_pswd(QTableWidget *widget, int row, const QDate &current_date)
{
    TableLoadingRAII lock;
    auto date_item = widget->item(row, constants::date_column_idx);
    auto pswd_item = widget->item(row, constants::pswd_column_idx);
    if (!date_item || !pswd_item)
        return;
    const auto &date = QDate::fromString(date_item->text(), "yyyy.MM.dd");
    if (!date.isValid())
        return;
    const auto delta = current_date.toJulianDay() - date.toJulianDay(); // Разница в датах.
    const qint64 basic_interval = 365; // Базовый интервал (в днях). В данном случае это год.
    if ((delta > (basic_interval * 3) / 4) && (delta < basic_interval)) { // (75..100)% от года - желтый.
        pswd_item->setBackground(Qt::yellow);
        qDebug() << "Highlight item yellow: " << delta;
    } else if (delta >= basic_interval) { // Более 100% от года - красный.
        pswd_item->setBackground(Qt::red);
        qDebug() << "Highlight item red: " << delta;
    } else {
        pswd_item->setBackground(QBrush{});
    }
}

// Совпадает ли строка с поисковым запросом по логину или комментарию.
// Колонка пароля намеренно исключена: она скрыта, а поиск по ней позволял бы
// подбирать символы пароля по частичным совпадениям. Скрытая дата тоже не
// участвует.
static bool row_matches_query(const QTableWidget *table, int row, const QString &query)
{
    for (int col = 0; col < table->columnCount(); ++col) {
        if (col == constants::pswd_column_idx || col == constants::date_column_idx) {
            continue;
        }
        const QTableWidgetItem *item = table->item(row, col);
        if (!item) {
            continue;
        }
        QString text = item->data(Qt::DisplayRole).toString();
        text.detach();
        const bool match = text.contains(query, Qt::CaseInsensitive);
        utils::erase_string(text);
        if (match) {
            return true;
        }
    }
    return false;
}

#define construct_recover_button(button)                                                                               \
    do {                                                                                                               \
        button = new QPushButton();                                                                                    \
        if (!button) {                                                                                                 \
            critical_message_box(QString::fromUtf8("Ошибка создания кнопки"),                                          \
                                 QString::fromUtf8("Нулевой указатель QPushButton."));                                 \
        } else {                                                                                                       \
            const QPixmap icon_map("://images/icons8-restore-page-24.png");                                            \
            button->setIcon(QIcon(icon_map));                                                                          \
            button->setIconSize(icon_map.rect().size());                                                               \
            button->setEnabled(false);                                                                                 \
            button->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);                                             \
            button->setToolTip(QString::fromUtf8("Восстановить данные из active-хранилища (icons8.com)"));             \
            ui->horizontalLayout->addWidget(button);                                                                   \
            connect(button, &QPushButton::clicked, this, &Widget::btn_recover_from_backup_clicked);                    \
        }                                                                                                              \
    } while (0)

#define construct_create_new_storage_button(button)                                                                    \
    do {                                                                                                               \
        button = new QPushButton();                                                                                    \
        if (!button) {                                                                                                 \
            critical_message_box(QString::fromUtf8("Ошибка создания кнопки"),                                          \
                                 QString::fromUtf8("Нулевой указатель QPushButton."));                                 \
        } else {                                                                                                       \
            const QPixmap icon_map("://images/icons8-key-24.png");                                                     \
            button->setIcon(QIcon(icon_map));                                                                          \
            button->setIconSize(icon_map.rect().size());                                                               \
            button->setEnabled(false);                                                                                 \
            button->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);                                             \
            button->setToolTip(QString::fromUtf8("Перенести данные в новое хранилище (icons8.com)"));                  \
            ui->horizontalLayout->addWidget(button);                                                                   \
            connect(button, &QPushButton::clicked, this, &Widget::btn_new_storage_with_transfer_clicked);              \
        }                                                                                                              \
    } while (0)

#define construct_clear_table_button(button)                                                                           \
    do {                                                                                                               \
        button = new QPushButton();                                                                                    \
        if (!button) {                                                                                                 \
            critical_message_box(QString::fromUtf8("Ошибка создания кнопки"),                                          \
                                 QString::fromUtf8("Нулевой указатель QPushButton."));                                 \
        } else {                                                                                                       \
            const QPixmap icon_map("://images/icons8-clear-24.png");                                                   \
            button->setIcon(QIcon(icon_map));                                                                          \
            button->setIconSize(icon_map.rect().size());                                                               \
            button->setEnabled(false);                                                                                 \
            button->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);                                             \
            button->setToolTip(QString::fromUtf8("Очистить текущую таблицу (icons8.com)"));                            \
            ui->horizontalLayout->addWidget(button);                                                                   \
            connect(button, &QPushButton::clicked, this, &Widget::btn_clear_table_clicked);                            \
        }                                                                                                              \
    } while (0)

#define construct_create_usb_key_button(button)                                                                        \
    do {                                                                                                               \
        button = new QPushButton();                                                                                    \
        if (!button) {                                                                                                 \
            critical_message_box(QString::fromUtf8("Ошибка создания кнопки"),                                          \
                                 QString::fromUtf8("Нулевой указатель QPushButton."));                                 \
        } else {                                                                                                       \
            const QPixmap icon_map("://images/icons8-usb-logo-24.png");                                                \
            button->setIcon(QIcon(icon_map));                                                                          \
            button->setIconSize(icon_map.rect().size());                                                               \
            button->setEnabled(false);                                                                                 \
            button->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);                                             \
            button->setToolTip(QString::fromUtf8("Записать мастер-фразу (ключ) на usb-носитель (icons8.com)"));        \
            ui->horizontalLayout->addWidget(button);                                                                   \
            connect(button, &QPushButton::clicked, this, &Widget::btn_create_usb_key_clicked);                         \
        }                                                                                                              \
    } while (0)

#define configure_table(widget)                                                                                                                                            \
    do {                                                                                                                                                                   \
        widget->setTabKeyNavigation(false);                                                                                                                                \
        widget->setFocusPolicy(Qt::ClickFocus);                                                                                                                            \
        widget->setSortingEnabled(false);                                                                                                                                  \
                                                                                                                                                                           \
        QStringList table_header{QString::fromUtf8("Логин"), QString::fromUtf8("Пароль"),                                                                                  \
                                 QString::fromUtf8("Комментарии"), QString::fromUtf8("Дата")};                                                                             \
        widget->setColumnCount(table_header.size());                                                                                                                       \
        widget->setHorizontalHeaderLabels(table_header);                                                                                                                   \
        widget->verticalHeader()->setVisible(false);                                                                                                                       \
                                                                                                                                                                           \
        widget->setColumnWidth(0, 210);                                                                                                                                    \
        widget->setColumnWidth(1, 200);                                                                                                                                    \
        widget->setColumnHidden(constants::date_column_idx, true);                                                                                                         \
        widget->horizontalHeader()->setSectionResizeMode(constants::comments_column_idx, QHeaderView::Stretch);                                                            \
                                                                                                                                                                           \
        PassEditDelegate *global_delegate = new PassEditDelegate(widget);                                                                                                  \
        widget->setItemDelegate(global_delegate);                                                                                                                          \
                                                                                                                                                                           \
        widget->installEventFilter(this);                                                                                                                                  \
        widget->viewport()->installEventFilter(this);                                                                                                                      \
        widget->setEditTriggers(QAbstractItemView::DoubleClicked);                                                                                                         \
        widget->setContextMenuPolicy(Qt::CustomContextMenu);                                                                                                               \
                                                                                                                                                                           \
        /* Отключаем деструктивный системный механизм выделения Qt 6.11 */                                                 \
        widget->setSelectionMode(QAbstractItemView::NoSelection);                                                                                                          \
        widget->setSelectionBehavior(QAbstractItemView::SelectItems);                                                                                                      \
        widget->setStyleSheet("QTableWidget { outline: 0; } QTableWidget::item { border: none; }");                                                                        \
                                                                                                                                                                           \
        connect(widget, &QTableWidget::customContextMenuRequested, this,                                                                                                   \
                &Widget::tableWidget_customContextMenuRequested);                                                                                                          \
        connect(widget, &QTableWidget::itemChanged, this, &Widget::tableWidget_itemChanged);                                                                               \
                                                                                                                                                                           \
        /* Синхронно обновляем таблицу при перемещении фокуса (клик по любой ячейке) */                      \
        connect(widget->selectionModel(), &QItemSelectionModel::currentChanged, this,                                                                                      \
                [wPtr = widget](const QModelIndex &current, const QModelIndex &previous) {                                                                                 \
                    Q_UNUSED(previous);                                                                                                                                    \
                    if (current.isValid() && wPtr) {                                                                                                                       \
                        /* update() может быть оптимизирован Qt, viewport()->repaint() принудительно перерисует экран */ \
                        wPtr->viewport()->repaint();                                                                                                                       \
                    }                                                                                                                                                      \
                });                                                                                                                                                        \
                                                                                                                                                                           \
        /* Двойной клик по-прежнему открывает полноценный рабочий редактор */                                      \
        connect(widget, &QTableWidget::itemDoubleClicked, this, [](QTableWidgetItem *item) {                                                                               \
            if (item && item->tableWidget() && item->column() == constants::pswd_column_idx) {                                                                             \
                item->tableWidget()->editItem(item);                                                                                                                       \
            }                                                                                                                                                              \
        });                                                                                                                                                                \
    } while (0)

#define configure_actions                                                                                              \
    do {                                                                                                               \
        copyAct = new QAction(QIcon(), tr("&Копировать ячейку"), this);                                                \
        copyAct->setShortcuts(QKeySequence::Copy);                                                                     \
        copyAct->setShortcutContext(Qt::WidgetWithChildrenShortcut); /* <--- ДОБАВИТЬ */                       \
        connect(copyAct, &QAction::triggered, this, &Widget::copy_to_clipboard);                                       \
                                                                                                                       \
        removeAct = new QAction(QIcon(), tr("&Удалить строку"), this);                                                 \
        removeAct->setShortcut(QKeySequence::Delete); /* Лучше setShortcut вместо setShortcuts */           \
        removeAct->setShortcutContext(Qt::WidgetWithChildrenShortcut); /* <--- ДОБАВИТЬ */                     \
        connect(removeAct, &QAction::triggered, this, &Widget::delete_row);                                            \
                                                                                                                       \
        updatePassAct = new QAction(QIcon(), tr("&Обновить пароль"), this);                                            \
        connect(updatePassAct, &QAction::triggered, this, &Widget::update_pass);                                       \
                                                                                                                       \
        showPassAct = new QAction(QIcon(), tr("&Показать пароль"), this);                                              \
        connect(showPassAct, &QAction::triggered, this, &Widget::show_pass);                                           \
                                                                                                                       \
        showPassDateAct = new QAction(QIcon(), tr("&Показать дату изменения пароля"), this);                           \
        connect(showPassDateAct, &QAction::triggered, this, &Widget::show_pass_date);                                  \
    } while (0)

#ifdef QT_DEBUG
/**
 * @brief Тест на корректность функций "вперед-назад" генераторов гаммы с проверкой значений.
 */
static int run_test()
{
    constexpr int offset = 120'000;
    constexpr int base_size = 64;
    const int total_steps = offset + base_size;

    QFutureWatcher<std::shared_ptr<lfsr_rng::Generators>> watcher_enc;
    lfsr_rng::STATE state_inner{2929, 14359, 45922, 39695, 53744, 53089, 18177, 45209};

    watcher_enc.setFuture(password::worker->seed(state_inner));
    watcher_enc.waitForFinished();

    Encryption mEnc;
    mEnc.gamma_gen = watcher_enc.result();

    // Защита: проверяем, что указатель успешно инициализировался в куче
    if (!mEnc.gamma_gen) {
        qDebug() << "ERROR: Тестовый генератор не был создан (nullptr).";
        return -1;
    }

    // Запоминаем самое первое число
    const uint64_t init_value = mEnc.gamma_gen->peek_u64();
    qDebug() << "1: " << init_value << ", " << mEnc.counter;

    // Массив для фиксации ВСЕХ сгенерированных чисел при движении вперед
    QVector<uint64_t> forward_history;
    forward_history.reserve(total_steps);

    // Шаг 1: Сдвиг вперед на величину offset
    for (int i = 0; i < offset; ++i) {
        forward_history.append(mEnc.gamma_gen->next_u64());
        mEnc.counter++;
    }

    // Шаг 2: Сдвиг вперед на (base_size - 1)
    for (int i = 0; i < base_size - 1; ++i) {
        forward_history.append(mEnc.gamma_gen->next_u64());
        mEnc.counter++;
    }

    // Шаг 3: Последний одиночный сдвиг вперед с фиксацией пикового значения
    uint64_t tmp = mEnc.gamma_gen->next_u64();
    forward_history.append(tmp);
    mEnc.counter++;
    qDebug() << "2: " << tmp << ", " << mEnc.counter;

    // Шаг 4: Откат назад с жесткой сверкой значений на каждом шаге
    bool values_match = true;
    for (int i = 0; i < total_steps; ++i) {
        tmp = mEnc.gamma_gen->back_u64();
        mEnc.counter--;

        // Индекс исторического числа при движении назад (идет от конца к началу)
        int history_idx = total_steps - 1 - i;
        if (tmp != forward_history[history_idx]) {
            qDebug() << "ERROR: Значение при откате не совпало на шаге" << i
                     << "Ожидалось:" << forward_history[history_idx] << "Получено:" << tmp;
            values_match = false;
        }
    }

    const uint64_t final_peek = mEnc.gamma_gen->peek_u64();
    qDebug() << "3: " << tmp << ", " << mEnc.counter;

    // Условия успешности теста:
    // 1. Начальное состояние совпало с финальным
    // 2. ВСЕ числа при откате назад бит-в-бит совпали с историей движения вперед
    if (init_value == final_peek && values_match) {
        qDebug() << "SUCCESS: Тест генератора успешно пройден!";
        return 0;
    } else {
        qDebug() << "FAILURE: Тест провален. Состояние или значения нарушены.";
        return -1;
    }
}
#endif

Widget::Widget(QWidget *parent) : QWidget(parent), ui(new Ui::Widget)
{
#ifdef QT_DEBUG
    const auto result = run_test();
    if (result < 0) {
        critical_message_box("", QString::fromUtf8("Не пройден критический тест."));
        return;
    }
#endif

    ui->setupUi(this);
    QString app_title = QString::fromUtf8("AllPass 128-bit ");
    // Версия ПО; она же — метка формата в файле хранилища.
    app_title.append(version::current_label());
    app_title.append(QString::fromUtf8(" - Менеджер паролей"));
    this->setWindowTitle(app_title);

    connect(this, &Widget::master_phrase_ready, this, &Widget::set_master_key);
    connect(this, &Widget::master_key_set, this, &Widget::finish_master_key);
    connect(this, &Widget::master_phrase_discarded, this, &Widget::discard_master_key);
    connect(this, &Widget::passwords_ready, this, &Widget::insert_new_password);
    connect(this, &Widget::row_deleted, this, &Widget::update_number_of_rows);
    connect(this, &Widget::row_inserted, this, &Widget::update_number_of_rows);
    connect(this, &Widget::table_changed, this, &Widget::update_table_info);

    ui->spbx_pass_len->setSingleStep(constants::password_len_step);
    g_current_password_len = ui->spbx_pass_len->value();

    ui->btn_generate->setText(QString::fromUtf8("\xE2\x9E\x95")); // "+" sign
    ui->btn_generate->setEnabled(false);

    // Ловим клики по пустому фону самого окна
    this->installEventFilter(this);
    this->setFocusPolicy(Qt::ClickFocus);

    construct_recover_button(btn_recover_from_backup);

    construct_create_usb_key_button(btn_create_usb_key);

    construct_create_new_storage_button(btn_new_storage_with_transfer);

    construct_clear_table_button(btn_clear_table);

    configure_table(ui->tableWidget);

    // Поиск: фильтрует только видимость строк, данные таблицы не меняются.
    connect(ui->searchLineEdit, &QLineEdit::textChanged, this, [this]() { apply_filter(); });
    ui->searchLineEdit->installEventFilter(this);

    // Ctrl+F — переход к полю поиска из любого места окна.
    auto *find_action = new QAction(this);
    find_action->setShortcut(QKeySequence::Find);
    find_action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(find_action, &QAction::triggered, this, [this]() {
        ui->searchLineEdit->setFocus();
        ui->searchLineEdit->selectAll();
    });
    this->addAction(find_action);

    configure_actions;

    ui->tableWidget->addAction(copyAct);
    ui->tableWidget->addAction(removeAct);

    connect(&watcher_seed_pass_gen, &QFutureWatcher<lfsr_rng::Generators>::finished, this,
            &Widget::finish_password_generator);

#if defined(Q_OS_LINUX) || defined(Q_OS_WIN)
    auto decryptedPinBytes = utils_global::get_global_pin_decrypted();
    std::string_view pinView(decryptedPinBytes.constData(), static_cast<size_t>(decryptedPinBytes.size()));

    UsbStorages usb_storages{pinView};
    *g_usb_hashes = usb_storages.tryToReadKey();
    if (!g_usb_hashes->isEmpty()) {
        g_use_usb_token = true;
        update_master_phrase();
        if (g_use_usb_token) { // Пользователь выбрал ключ.
            g_use_usb_token = false;
            return;
        }
        // Устаревший ключ уже запланировал переход к вводу мастер-фразы:
        // не ставим второй такой же вызов, иначе фразу попросят дважды.
        if (mStaleKeyFallbackScheduled) {
            return;
        }
    }
#endif
    g_use_usb_token = false;
    // Диалог мастер-фразы показываем уже после возврата в цикл событий,
    // чтобы главное окно успело отрисоваться.
    QTimer::singleShot(0, this, [this]() { update_master_phrase(); });
}

Widget::~Widget()
{
    // Состояние генератора позволяет воспроизвести поток паролей,
    // поэтому не оставляем его жить до статической деструкции.
    password::pass_gen.reset();

    // Хэши USB-токенов тоже больше не нужны.
    for (UsbToken &token : *g_usb_hashes) {
        utils::erase_bytes(token.data);
        token.file_path.clear();
    }
    g_usb_hashes->clear();

    clear_key_replacement_material();
    mReplacementOldPath.clear();
    mReplacementKeyName.clear();

    delete ui;
}

bool Widget::eventFilter(QObject *object, QEvent *event)
{
    // Клавиши в поле поиска: Esc сбрасывает фильтр, Enter/↓ уводят фокус
    // в таблицу, чтобы фильтр можно было не закрывать.
    if (object == ui->searchLineEdit && event->type() == QEvent::KeyPress) {
        auto *key_event = static_cast<QKeyEvent *>(event);
        switch (key_event->key()) {
        case Qt::Key_Escape:
            ui->searchLineEdit->clear();
            ui->searchLineEdit->clearFocus();
            return true;
        case Qt::Key_Return:
        case Qt::Key_Enter:
        case Qt::Key_Down:
            ui->tableWidget->setFocus();
            // Становимся на первую видимую строку, чтобы можно было сразу
            // работать с результатами поиска с клавиатуры.
            for (int row = 0; row < ui->tableWidget->rowCount(); ++row) {
                if (!ui->tableWidget->isRowHidden(row)) {
                    ui->tableWidget->setCurrentCell(row, constants::login_column_idx);
                    break;
                }
            }
            return true;
        default:
            break;
        }
    }

    if (event->type() == QEvent::MouseButtonPress) {
        QMouseEvent *mouseEvent = static_cast<QMouseEvent *>(event);

        if (object == ui->tableWidget || object == ui->tableWidget->viewport()) {
            QModelIndex index = ui->tableWidget->indexAt(mouseEvent->pos());

            if (!index.isValid()) {
                // Пользователь кликнул по ПУСТОМУ месту таблицы
                ui->tableWidget->setCurrentIndex(QModelIndex());

                // Очищаем состояние фокуса ячеек
                ui->tableWidget->setCurrentCell(-1, -1);
                ui->tableWidget->clearSelection();

                ui->tableWidget->viewport()->repaint();

                ui->tableWidget->clearFocus();
                this->setFocus();
                return true;
            }
        }
        // Клик по фону самого окна
        else if (object == this) {
            // Точно так же штатно закрываем редактор перед сбросом фокуса таблицы
            ui->tableWidget->setCurrentIndex(QModelIndex());

            ui->tableWidget->setCurrentCell(-1, -1);
            ui->tableWidget->clearSelection();
            ui->tableWidget->clearFocus();
            this->setFocus();
            ui->tableWidget->viewport()->repaint();
            return true;
        }
    }

    return QWidget::eventFilter(object, event);
}

void Widget::closeEvent(QCloseEvent *event)
{
    // Проверяем, были ли вообще изменения.
    // Если таблица не менялась (is_modified == false), просто закрываем приложение без лишних вопросов!
    if (!this->is_modified) {
        event->accept();
        return;
    }

    // 1. Спрашиваем пользователя только если есть несохраненные данные
    ExitAction action =
        before_exit_message_box(tr("Подтверждение выхода"), tr("Сохранить изменения в таблице перед выходом?"));

    if (action == ExitAction::SaveAndExit) {
        // 2. Пытаемся сохранить
        if (save_to_store()) {
            event->accept(); // Сохранение успешно, закрываем
        } else {
            // Если сохранение сорвалось (например, диск защищен от записи или ошибка валидации),
            // мы обязаны предупредить пользователя, почему окно не закрылось
            QMessageBox::critical(this, tr("Ошибка"), tr("Не удалось сохранить данные. Выход отменен."));
            event->ignore();
        }
    } else if (action == ExitAction::DiscardAndExit) {
        event->accept(); // Закрываем без сохранения
    } else {
        event->ignore(); // Пользователь нажал "Отмена" или Esc
    }
}

void Widget::copy_to_clipboard()
{
    QTableWidgetItem *item_to_copy = pointers::selected_context_table_item;
    QModelIndex current_index = ui->tableWidget->currentIndex();

    if (!item_to_copy && current_index.isValid()) {
        item_to_copy = ui->tableWidget->item(current_index.row(), current_index.column());
    }

    int target_column = -1;
    if (item_to_copy)
        target_column = item_to_copy->column();
    else if (current_index.isValid())
        target_column = current_index.column();

    if (target_column < 0) {
        pointers::selected_context_table_item = nullptr;
        return;
    }

    QString direct_text;
    if (target_column == constants::pswd_column_idx) {
        // Пароль берём из внутренней роли: DisplayRole — маска.
        if (item_to_copy) {
            if (const auto *crypto = as_crypto_item(item_to_copy))
                direct_text = crypto->secret();
        } else if (current_index.isValid()) {
            if (const auto *crypto = as_crypto_item(ui->tableWidget->item(current_index.row(), current_index.column())))
                direct_text = crypto->secret();
        }
    } else if (item_to_copy) {
        direct_text = item_to_copy->text();
    } else if (current_index.isValid()) {
        direct_text = current_index.data(Qt::DisplayRole).toString();
    }
    direct_text.detach();

    if (direct_text.isEmpty() && !item_to_copy) {
        pointers::selected_context_table_item = nullptr;
        return;
    }

    QClipboard *clipboard = QApplication::clipboard();

    // Сброс старого таймера (ваш корректный код)
    QTimer *oldTimer = this->findChild<QTimer *>("clipboard_timer");
    if (oldTimer) {
        QPersistentModelIndex oldIndex = oldTimer->property("pIndex").value<QPersistentModelIndex>();
        if (oldIndex.isValid()) {
            auto oldItem = ui->tableWidget->item(oldIndex.row(), oldIndex.column());
            if (oldItem) {
                TableLoadingRAII lock;
                oldItem->setData(roles::AnimationRole, QVariant());
            }
            highlight_pswd(ui->tableWidget, oldIndex.row(), QDate::currentDate());
        }
        oldTimer->stop();
        oldTimer->deleteLater();
        oldTimer->setObjectName("");
    }

    if (target_column == constants::pswd_column_idx) {
        clipboard->setText(direct_text);

        // Таймеру нужен пароль для сверки с буфером ОС. Держим его в
        // shared_ptr с затирающим deleter'ом: даже если таймер будет удалён
        // раньше срока, строка не освободится незатёртой.
        auto secret = std::shared_ptr<QString>(new QString(direct_text), SecretStringDeleter{});
        utils::erase_string(direct_text);

        QModelIndex modelIndex =
            item_to_copy ? ui->tableWidget->model()->index(item_to_copy->row(), item_to_copy->column()) : current_index;

        QPersistentModelIndex pIndex(modelIndex);
        int timeoutMs = 30 * 1000;
        int intervalMs = 50;

        QTimer *timer = new QTimer(this);
        timer->setObjectName("clipboard_timer");
        timer->setProperty("pIndex", QVariant::fromValue(pIndex));

        QElapsedTimer elapsedTimer;
        elapsedTimer.start();

        connect(timer, &QTimer::timeout, this,
                [this, pIndex, clipboard, timer, timeoutMs, elapsedTimer, secret]() mutable {
                    const QString &secret_text = *secret;

                    // Если строку/ячейку удалили посреди работы таймера
                    if (!pIndex.isValid()) {
                        // 1. Проверяем, совпадает ли текущий текст в буфере ОС с нашим
                        // паролем
                        QString clipboard_text = clipboard->text();
                        const bool same = (clipboard_text == secret_text);
                        utils::erase_string(clipboard_text);

                        if (same) {
                            clipboard->clear(); // Намертво затираем пароль из памяти
                                                // операционной системы!

                            if (this->isActiveWindow()) {
                                QMessageBox::information(this, tr("Безопасность"),
                                                         tr("Строка удалена. Буфер обмена принудительно очищен."));
                            }
                        }

                        // 2. Затираем строку пароля внутри самой лямбды
                        utils::erase_string(*secret);

                        timer->stop();
                        timer->deleteLater();
                        return;
                    }

                    auto currentItem = ui->tableWidget->item(pIndex.row(), pIndex.column());
                    qint64 elapsed = elapsedTimer.elapsed();

                    if (elapsed < timeoutMs) {
                        double progress = 1.0 - (static_cast<double>(elapsed) / timeoutMs);

                        QLinearGradient gradient(0, 0, 1, 0);
                        gradient.setCoordinateMode(QGradient::ObjectBoundingMode);
                        gradient.setColorAt(0, QColor(255, 170, 0));
                        gradient.setColorAt(progress, QColor(255, 170, 0));
                        gradient.setColorAt(qMin(progress + 0.001, 1.0), Qt::transparent);

                        if (currentItem) {
                            TableLoadingRAII lock;
                            currentItem->setData(roles::AnimationRole, QBrush(gradient));
                        } else {
                            TableLoadingRAII lock;
                            ui->tableWidget->model()->setData(pIndex, QBrush(gradient), roles::AnimationRole);
                        }

                        ui->tableWidget->viewport()->update(ui->tableWidget->visualRect(pIndex));
                    } else {
                        timer->stop();
                        timer->deleteLater();

                        if (currentItem) {
                            TableLoadingRAII lock;
                            currentItem->setData(roles::AnimationRole, QVariant());
                        } else {
                            TableLoadingRAII lock;
                            ui->tableWidget->model()->setData(pIndex, QVariant(), roles::AnimationRole);
                        }

                        highlight_pswd(ui->tableWidget, pIndex.row(), QDate::currentDate());

                        QString current_clipboard_text = clipboard->text();
                        const bool same = (current_clipboard_text == secret_text);
                        utils::erase_string(current_clipboard_text);

                        if (same) {
                            clipboard->clear();
                            if (this->isActiveWindow()) {
                                QMessageBox::information(this, tr("Безопасность"), tr("Буфер обмена очищен."));
                            }
                        }

                        // Затираем пароль, когда таймер отстрелялся
                        utils::erase_string(*secret);
                    }
                });

        timer->start(intervalMs);
    } else {
        // Если это не пароль, просто копируем текст
        clipboard->setText(item_to_copy ? item_to_copy->text() : direct_text);

        // Для обычных (не секретных) колонок очищаем строку сразу на стеке
        utils_global::erase_string(direct_text);
    }

    pointers::selected_context_table_item = nullptr;
}

void Widget::delete_row()
{
    // Вычисляем индекс строки для удаления
    const int row = !pointers::selected_context_table_item ? ui->tableWidget->currentRow()
                                                           : pointers::selected_context_table_item->row();

    // Если строка не выбрана (индекс -1), ничего не делаем и выходим
    if (row < 0 || row >= ui->tableWidget->rowCount()) {
        return;
    }

    // Спрашиваем пользователя только тогда, когда строка действительно есть
    if (!question_message_box(tr("Удаление текущей строки"),
                              tr("Вы действительно хотите удалить выделенную строку?"))) {
        return;
    }

    // Безопасное удаление с блокировкой сигналов
    ui->tableWidget->blockSignals(true);
    ui->tableWidget->removeRow(row);
    ui->tableWidget->blockSignals(false);

    this->is_modified = true;
    pointers::selected_context_table_item = nullptr;

    emit row_deleted();
}

void Widget::update_pass()
{
    if (!pointers::selected_context_table_item) {
        return;
    }

    if (pointers::selected_context_table_item->column() == constants::pswd_column_idx) {

        // Проверяем старый пароль на пустоту без копирования plaintext.
        bool has_old_password = false;
        if (const auto *crypto = as_crypto_item(pointers::selected_context_table_item)) {
            has_old_password = !crypto->secretIsEmpty();
        } else {
            // Не наш айтем (в норме пароль всегда CryptoTableItem): у чужого
            // элемента текст и есть значение.
            has_old_password = !pointers::selected_context_table_item->text().isEmpty();
        }

        if (has_old_password) {
            if (!question_message_box(tr("Замена текущего пароля новым"), tr("Вы действительно хотите заменить "
                                                                             "выделенный пароль новым?"))) {
                return;
            }
        }

        const int pass_level = ui->cmbbx_password_level->currentIndex();

        // Запрашиваем пароль из буфера
        QString pswd = utils_global::try_to_get_password(g_current_password_len, pass_level);

        // Если буфер пуст или вернул обрубок,
        // полностью сбрасываем строку перед повторным запросом
        if (pswd.length() < g_current_password_len) {
            utils::erase_string(pswd); // Уничтожаем дефектную строку

            // Наполняем буфер заново (синхронно дожидаясь через waitForFinished)
            utils_global::request_passwords(watcher_passwords, g_current_password_len);

            // Пробуем получить пароль еще раз в чистую строку
            pswd = utils_global::try_to_get_password(g_current_password_len, pass_level);
        }

        // Записываем чистый пароль в модель ячейки. Дату ставит сама
        // программа: спрашивать «оставить прежнюю?» при нажатой кнопке
        // «Обновить пароль» бессмысленно.
        QScopedValueRollback<bool> date_guard(mDateManagedByApp, true);
        // Секрет записывается только через EditRole; DisplayRole — маска.
        pointers::selected_context_table_item->setData(Qt::EditRole, pswd);

        // Принудительно затираем нулями локальную копию
        // переменной pswd в стеке UI-потока перед выходом из функции!
        utils::erase_string(pswd);

        information_message_box(QString::fromUtf8("Успех"), QString::fromUtf8("Пароль был обновлен"));
    }

    pointers::selected_context_table_item = nullptr;
}

void Widget::show_pass()
{
    QTableWidgetItem *item = pointers::selected_context_table_item;
    if (!item || item->column() != constants::pswd_column_idx) {
        pointers::selected_context_table_item = nullptr;
        return;
    }

    QString pswd;
    if (const auto *crypto = as_crypto_item(item))
        pswd = crypto->secret();
    if (pswd.isEmpty()) {
        utils::erase_string(pswd);
        pointers::selected_context_table_item = nullptr;
        information_message_box(QString::fromUtf8("Просмотр пароля"), QString::fromUtf8("Ячейка пуста."));
        return;
    }

    // Пароль показываем только в модальном окне с автозакрытием:
    // без выделения текста (чтобы значение нельзя было скопировать мимо
    // таймера очистки буфера) и с затиранием содержимого при закрытии.
    constexpr int show_timeout_sec = 10;

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Просмотр пароля"));
    dialog.setModal(true);

    auto *layout = new QVBoxLayout(&dialog);

    auto *password_label = new QLabel(pswd, &dialog);
    password_label->setTextInteractionFlags(Qt::NoTextInteraction);
    password_label->setAlignment(Qt::AlignCenter);

    QFont mono_font = password_label->font();
    mono_font.setFamily(QStringLiteral("Consolas"));
    mono_font.setStyleHint(QFont::Monospace);
    mono_font.setPointSize(mono_font.pointSize() + 4);
    password_label->setFont(mono_font);
    layout->addWidget(password_label);

    auto *hint_label = new QLabel(&dialog);
    hint_label->setAlignment(Qt::AlignCenter);
    layout->addWidget(hint_label);

    auto *close_btn = new QPushButton(tr("Закрыть"), &dialog);
    layout->addWidget(close_btn, 0, Qt::AlignCenter);
    connect(close_btn, &QPushButton::clicked, &dialog, &QDialog::accept);

    int remaining_sec = show_timeout_sec;
    hint_label->setText(tr("Окно закроется через %1 с.").arg(remaining_sec));

    QTimer countdown;
    countdown.setInterval(1000);
    connect(&countdown, &QTimer::timeout, &dialog, [&dialog, &hint_label, &remaining_sec]() {
        --remaining_sec;
        if (remaining_sec <= 0) {
            dialog.accept();
            return;
        }
        hint_label->setText(tr("Окно закроется через %1 с.").arg(remaining_sec));
    });
    countdown.start();

    dialog.exec();

    countdown.stop();
    password_label->setText(QString());
    utils::erase_string(pswd);
    pointers::selected_context_table_item = nullptr;
}

void Widget::show_pass_date()
{
    if (!pointers::selected_context_table_item) {
        return;
    }
    QString date{};
    if (pointers::selected_context_table_item->column() == constants::pswd_column_idx) {
        const int row = pointers::selected_context_table_item->row();
        auto date_item = ui->tableWidget->item(row, constants::date_column_idx);
        if (date_item) {
            date = date_item->text();
        }
        if (!date.isEmpty()) {
            information_message_box(QString::fromUtf8(""), QString::fromUtf8("Дата обновления пароля: %1").arg(date));
        } else {
            information_message_box(QString::fromUtf8(""), QString::fromUtf8("Нет информации по дате."));
        }
    } else {
        ;
    }
    pointers::selected_context_table_item = nullptr;
}

void Widget::finish_master_key()
{
    QString storage_name = storage_manager->Name();
    if (!storage_name.isEmpty() && storage_manager->IsSuccess()) {
        storage_manager->RemoveTmpFile();

        const bool loaded = load_storage();
        emit table_changed();

        this->is_modified = false;

        storage_name = storage_manager->Name();
        if (loaded && !storage_name.isEmpty()) {
            QString status = QString::fromUtf8(" Активное хранилище: %1").arg(storage_name);
            // Версия в хвосте файла: видна всегда (у старой базы до конвертации
            // будет v4.*, после — текущая).
            const QString version = storage_manager->VersionLabel();
            if (!version.isEmpty()) {
                status += QString::fromUtf8(" · %1").arg(version);
            }
            if (mStorageConverted || mStorageRenamed) {
                // Короткая пометка: файл приведён к текущему формату (и имени).
                status += QString::fromUtf8(" (обновлено)");
            }
            ui->lbl_active_storage->setText(status);

            // База открыта по мастер-фразе после обнаружения старого ключа —
            // устанавливаем новый ключ и удаляем старый.
            if (mKeyReplacementPending) {
                finish_key_replacement();
            }
        } else {
            ui->lbl_active_storage->setText(QString::fromUtf8(" Активное хранилище: недоступно."));
            if (!mStaleKeyFallbackScheduled) {
                warning_message_box(QString::fromUtf8("Неудача"), QString::fromUtf8("Ключ не был установлен."));
                if (mKeyReplacementPending) {
                    cancel_key_replacement();
                }
            }
        }
    } else if (!mStaleKeyFallbackScheduled) {
        warning_message_box(QString::fromUtf8("Неудача"), QString::fromUtf8("Ключ не был установлен."));
        if (mKeyReplacementPending) {
            cancel_key_replacement();
        }
    }

    // Любой исход уже обработан: ключи автоконвертации больше не нужны
    // (при успешной конвертации они стёрты внутри convert_legacy_storage).
    mConversionPending = false;
    utils::clear_lfsr_hash(mConversionEnc);
    utils::clear_lfsr_hash(mConversionInner);
}

void Widget::handle_stale_usb_key(const QString &reason)
{
    const QString old_path = mUsedUsbKeyPath;
    const QString old_name = mUsedUsbKeyName;

    g_use_usb_token = false;
    mUsedUsbToken = false;

    // Токен больше не нужен: затираем расшифрованные хэши.
    for (UsbToken &token : *g_usb_hashes) {
        utils::erase_bytes(token.data);
        token.file_path.clear();
    }
    g_usb_hashes->clear();
    QVector<UsbToken>().swap(*g_usb_hashes);

    cancel_key_replacement();
    bool replace = false;
    if (!old_path.isEmpty()) {
        replace = ask_replace_stale_usb_key(reason);
    } else {
        warning_message_box(QString::fromUtf8("USB-ключ устарел"),
                            reason + QString::fromUtf8("\n\nВведите мастер-фразу, чтобы продолжить."));
    }

    if (replace) {
        // Имя нового ключа можно изменить; по умолчанию подставляем имя
        // старого ключа (или стандартное, если в токене его не было).
        const QString key_name =
            ask_usb_key_name(this, old_name.isEmpty() ? QString::fromUtf8("Дефолтный ключ") : old_name);
        if (!key_name.isEmpty()) {
            mKeyReplacementPending = true;
            mReplacementOldPath = old_path;
            mReplacementKeyName = key_name;
        }
    }

    // Открыть существующее хранилище старым ключом нельзя — переходим
    // к вводу мастер-фразы (после согласия она же нужна для нового ключа).
    mStaleKeyFallbackScheduled = true;
    QTimer::singleShot(0, this, [this]() { update_master_phrase(); });
}

void Widget::clear_key_replacement_material()
{
    mKeyReplacementMaterialReady = false;
    utils::clear_lfsr_hash(mReplacementStorageV4);
    utils::clear_lfsr_hash(mReplacementEncryptionV4);
    utils::clear_lfsr_hash(mReplacementInnerV4);
    utils::clear_lfsr_hash(mReplacementStorageV5);
    utils::clear_lfsr_hash(mReplacementEncryptionV5);
    utils::clear_lfsr_hash(mReplacementInnerV5);
}

void Widget::cancel_key_replacement()
{
    clear_key_replacement_material();
    mKeyReplacementPending = false;
    mReplacementOldPath.clear();
    mReplacementKeyName.clear();
}

void Widget::finish_key_replacement()
{
    if (!mKeyReplacementPending) {
        return;
    }

    const QString old_path = mReplacementOldPath;
    const QString key_name = mReplacementKeyName;
    if (!mKeyReplacementMaterialReady || old_path.isEmpty()) {
        cancel_key_replacement();
        return;
    }

    // Имя токена должно соответствовать активному файлу хранилища, а режим
    // хэшей шифрования — фактическому формату содержимого (после возможной
    // автоконвертации v4 -> v5 и переименования базы).
    const QString active_name = storage_manager->Name();
    lfsr_hash::u128 hash_storage{0, 0};
    bool name_found = false;
    if (utils_global::generate_storage_name(mReplacementStorageV5, HashMode::V5) == active_name) {
        hash_storage = mReplacementStorageV5;
        name_found = true;
    } else if (utils_global::generate_storage_name(mReplacementStorageV4, HashMode::V4) == active_name) {
        hash_storage = mReplacementStorageV4;
        name_found = true;
    }

    if (!name_found) {
        warning_message_box(QString::fromUtf8("Замена USB-ключа"),
                            QString::fromUtf8("Не удалось установить новый ключ: "
                                              "активное хранилище не совпадает с мастер-фразой."));
        cancel_key_replacement();
        return;
    }

    const HashMode content_mode = storage_manager->GetHashMode();
    lfsr_hash::u128 hash_enc = content_mode == HashMode::V5 ? mReplacementEncryptionV5 : mReplacementEncryptionV4;
    lfsr_hash::u128 hash_inner = content_mode == HashMode::V5 ? mReplacementInnerV5 : mReplacementInnerV4;

    QByteArray data = build_usb_key_payload(hash_storage, hash_enc, hash_inner, key_name);
    utils::clear_lfsr_hash(hash_storage);
    utils::clear_lfsr_hash(hash_enc);
    utils::clear_lfsr_hash(hash_inner);

    const QString root_path = QFileInfo(old_path).absolutePath();
    const QString token_file_name = active_name + QStringLiteral(".enc");

    bool ok = false;
    bool old_removed = true;
    QString error;
    {
        auto pin_bytes = utils_global::get_global_pin_decrypted();
        if (pin_bytes.isEmpty()) {
            error = QString::fromUtf8("Не удалось получить PIN-код сеанса.");
        } else {
            std::string_view pin_view(pin_bytes.constData(), static_cast<size_t>(pin_bytes.size()));
            UsbStorages writer{pin_view};
            ok = writer.writeTokenTo(root_path, token_file_name, data, old_path, &old_removed, &error);
        }
    }
    utils::erase_bytes(data);
    cancel_key_replacement();

    if (!ok) {
        warning_message_box(QString::fromUtf8("Замена USB-ключа"),
                            QString::fromUtf8("Не удалось установить новый USB-ключ.\n%1").arg(error));
    } else if (!old_removed) {
        warning_message_box(QString::fromUtf8("Замена USB-ключа"),
                            QString::fromUtf8("Новый USB-ключ установлен, но старый файл удалить не удалось. "
                                              "Удалите его с носителя вручную."));
    } else {
        information_message_box(QString::fromUtf8("Замена USB-ключа"),
                                QString::fromUtf8("Новый USB-ключ установлен, старый ключ удалён."));
    }
}

void Widget::finish_password_generator()
{
    password::pass_gen = watcher_seed_pass_gen.result();
    if (password::pass_gen && password::pass_gen->is_succes()) {
        ui->btn_generate->setEnabled(true);
        ui->btn_generate->setFocus();
        // Поток гарантированно завершен, куча генератора паролей валидна.
        // Теперь можно безопасно запускать логику загрузки таблицы!
        emit master_key_set();
    } else {
        ui->btn_generate->setEnabled(false);
        warning_message_box(QString::fromUtf8("Неудача"), QString::fromUtf8("Генератор паролей не был установлен."));
    }
}

security::SecureByteArray Widget::ask_master_phrase(bool repeat_only)
{
    MasterPhraseDialog dialog(repeat_only, this);
    if (dialog.exec() != QDialog::Accepted)
        return security::SecureByteArray();
    return dialog.take_phrase();
}

void Widget::update_master_phrase()
{
    security::SecureByteArray textBytes; // Сырые UTF-8 байты мастер-фразы
    QString storage_name; // Имя хранилища, выведенное из фразы (без USB-ключа)
    // Режим хэширования, с которым будет открыто (или создано) хранилище.
    HashMode hash_mode = HashMode::V5;

    // Каждое открытие начинается с чистого состояния конвертации: хэши от
    // прошлой (возможно, неудачной) попытки не должны переиспользоваться.
    mConversionPending = false;
    mStorageConverted = false;
    mFixedStorageName.clear();
    mStorageRenamed = false;
    utils::clear_lfsr_hash(mConversionEnc);
    utils::clear_lfsr_hash(mConversionInner);
    mStaleKeyFallbackScheduled = false;
    mUsedUsbKeyPath.clear();
    mUsedUsbKeyName.clear();
    clear_key_replacement_material();

    // Хранилище считается существующим и при наличии только скрытой
    // резервной копии: иначе после удаления основного файла режим хэширования
    // был бы определён неверно и legacy-бэкап не расшифровался бы.
    const auto storage_exists = [this](const QString &name) {
        return storage_manager->FileIsExist(name) || storage_manager->BackupFileIsExist(name);
    };

    if (!g_use_usb_token) {
        textBytes = ask_master_phrase();
        if (textBytes.isEmpty()) {
            // Диалог отменён: без мастер-фразы работать нельзя.
            emit master_phrase_discarded();
            QTimer::singleShot(0, this, [this]() { close(); });
            return;
        }

        // Имя хранилища — детерминированная функция мастер-фразы и режима
        // хэширования. Проверяем варианты: актуальный v5 и прежний v4.
        // Первым ищем текущий формат.
        const auto make_name = [&textBytes](HashMode mode) {
            auto hash = utils_global::gen_hash_for_storage(textBytes.view(), mode);
            QString name = utils_global::generate_storage_name(hash, mode);
            utils::clear_lfsr_hash(hash);
            return name;
        };

        const QString v5_name = make_name(HashMode::V5);
        // Имя, под которым база должна храниться в текущем формате.
        // Используется для автоматического переименования уже
        // сконвертированной базы.
        mFixedStorageName = v5_name;

        QString found_name;
        HashMode found_mode = HashMode::V5;
        if (storage_exists(v5_name)) {
            found_name = v5_name;
            found_mode = HashMode::V5;
        } else {
            const QString v4_name = make_name(HashMode::V4);
            if (storage_exists(v4_name)) {
                found_name = v4_name;
                found_mode = HashMode::V4;
            }
        }

        if (!found_name.isEmpty()) {
            // Найдено существующее хранилище: открываем его в том режиме,
            // в котором оно было записано.
            storage_name = found_name;

            // Метка версии в файле авторитетнее имени: база могла быть
            // сконвертирована на месте, сохранив прежнее имя.
            const QString label = storage_manager->ReadVersionLabel(found_name);
            hash_mode =
                utils_global::is_known_version_label(label) ? utils_global::hash_mode_from_label(label) : found_mode;

            if (hash_mode != HashMode::V5) {
                // Пока байты фразы ещё в памяти, готовим ключи v5 для
                // автоконвертации при загрузке.
                mConversionEnc = utils_global::gen_hash_for_encryption(textBytes.view(), HashMode::V5);
                mConversionInner = utils_global::gen_hash_for_inner_encryption(textBytes.view(), HashMode::V5);
                mConversionPending = true;
            }

            if (mKeyReplacementPending) {
                // Готовим хэши для нового USB-ключа, пока мастер-фраза
                // доступна. Итоговый режим содержимого и имя файла станут
                // известны после загрузки и возможной конвертации базы.
                mReplacementStorageV4 = utils_global::gen_hash_for_storage(textBytes.view(), HashMode::V4);
                mReplacementEncryptionV4 = utils_global::gen_hash_for_encryption(textBytes.view(), HashMode::V4);
                mReplacementInnerV4 = utils_global::gen_hash_for_inner_encryption(textBytes.view(), HashMode::V4);
                mReplacementStorageV5 = utils_global::gen_hash_for_storage(textBytes.view(), HashMode::V5);
                mReplacementEncryptionV5 = utils_global::gen_hash_for_encryption(textBytes.view(), HashMode::V5);
                mReplacementInnerV5 = utils_global::gen_hash_for_inner_encryption(textBytes.view(), HashMode::V5);
                mKeyReplacementMaterialReady = true;
            }
        } else {
            // Файла нет — значит создаётся новое хранилище в актуальном
            // формате. Имя уже вычислено выше (v5_name).
            storage_name = v5_name;

            // Старый ключ заменять не для чего: пользователь ввёл фразу
            // нового хранилища.
            if (mKeyReplacementPending) {
                cancel_key_replacement();
            }

            // Просим повторить фразу, чтобы исключить опечатку
            // (иначе опечатка молча создаёт новую пустую базу).
            security::SecureByteArray confirmation = ask_master_phrase(true);

            if (confirmation.isEmpty()) {
                emit master_phrase_discarded();
                QTimer::singleShot(0, this, [this]() { close(); });
                return;
            }

            if (!confirmation.equals(textBytes.view())) {
                critical_message_box(QString::fromUtf8("Фразы не совпадают"),
                                     QString::fromUtf8("Мастер-фраза введена по-разному. "
                                                       "Попробуйте ещё раз."));
                QTimer::singleShot(0, this, [this]() { update_master_phrase(); });
                return;
            }
        }
    }
    // Структура для возврата трех хэшей одновременно
    struct DecoupledHashes
    {
        lfsr_hash::u128 storage;
        lfsr_hash::u128 encryption;
        lfsr_hash::u128 inner_encryption;
        QString key_name;
    };
    constexpr size_t single_hash_size = sizeof(lfsr_hash::u128); // 16 байт
    DecoupledHashes result = {{0, 0}, {0, 0}, {0, 0}};
    QString selected_usb_key_path;

    if (g_use_usb_token) {
        const QVector<UsbToken> &tokens = *g_usb_hashes;

        // Каждый пункт списка хранит ссылку на конкретный токен: при выборе
        // нельзя сопоставлять ключ только по отображаемому имени — на носителе
        // могут одновременно лежать старый и новый ключ с одинаковым именем.
        struct UsbKeyItem
        {
            int token_index = -1;
            QString key_name;
            QString label;
        };
        QVector<UsbKeyItem> key_items;
        QHash<QString, int> name_counts;
        for (int i = 0; i < tokens.size(); ++i) {
            const UsbToken &token = tokens.at(i);
            const auto total_bytes = token.data.size();
            // Нужны 48 байт хэшей + непустое имя ключа.
            if (total_bytes <= static_cast<int>(3 * single_hash_size))
                continue;

            const char *src_ptr = token.data.constData();
            const int offset = 3 * single_hash_size;
            const QString key_name = QString::fromUtf8(src_ptr + offset, total_bytes - offset);
            ++name_counts[key_name];
            key_items.append({i, key_name, key_name});
        }

        // Одинаковые отображаемые имена различаем по имени файла токена,
        // а при совпадении и имён файлов — по полному пути.
        QSet<QString> used_labels;
        for (UsbKeyItem &item : key_items) {
            const UsbToken &token = tokens.at(item.token_index);
            if (name_counts.value(item.key_name) > 1) {
                item.label = QStringLiteral("%1 — %2").arg(item.key_name, QFileInfo(token.file_path).fileName());
                if (used_labels.contains(item.label)) {
                    item.label = QStringLiteral("%1 — %2").arg(item.key_name, token.file_path);
                }
            }
            if (used_labels.contains(item.label)) {
                int suffix = 2;
                QString unique_label = item.label;
                while (used_labels.contains(unique_label)) {
                    unique_label = QStringLiteral("%1 (%2)").arg(item.label).arg(suffix++);
                }
                item.label = unique_label;
            }
            used_labels.insert(item.label);
        }

        // Свежие ключи удобнее видеть сверху. Имена обычно содержат версию,
        // поэтому сортируем по убыванию; числовой режим QCollator не путает
        // v5.10 с v5.9 (иначе «10» оказалось бы раньше «9»).
        {
            QCollator collator;
            collator.setCaseSensitivity(Qt::CaseInsensitive);
            collator.setNumericMode(true);
            std::sort(key_items.begin(), key_items.end(), [&collator](const UsbKeyItem &lhs, const UsbKeyItem &rhs) {
                const int by_name = collator.compare(lhs.key_name, rhs.key_name);
                if (by_name != 0)
                    return by_name > 0;
                return collator.compare(lhs.label, rhs.label) < 0;
            });
        }

        QStringList items;
        items.reserve(key_items.size());
        for (const UsbKeyItem &item : std::as_const(key_items)) {
            items << item.label;
        }

        QInputDialog dialog(this);
        dialog.setWindowTitle(tr("Выбор ключа (токена)"));
        dialog.setLabelText(tr("Выберите ключ из списка:"));
        dialog.setComboBoxItems(items);
        dialog.setComboBoxEditable(false);

        // Возвращаем стандартные кнопки и системный крестик
        dialog.setOkButtonText(tr("Выбрать"));
        dialog.setCancelButtonText(tr("Отмена"));
        // Гарантируем, что системные флаги окна стандартные (крестик на месте)
        dialog.setWindowFlags(dialog.windowFlags() | Qt::WindowCloseButtonHint);

        if (QDialogButtonBox *buttonBox = dialog.findChild<QDialogButtonBox *>()) {
            if (QPushButton *cancelBtn = buttonBox->button(QDialogButtonBox::Cancel)) {
                cancelBtn->setToolTip(tr("Будет предложен ввод мастер-фразы"));
            }
        }

        QString selected_label;
        // Запускаем окно и проверяем, что нажал пользователь
        if (dialog.exec() == QDialog::Accepted) {
            // Пользователь выбрал элемент и нажал "Выбрать" (или Enter)
            selected_label = dialog.textValue();
        } else {
            g_use_usb_token = false;
            return;
        }

        // Метки уникальны, поэтому находим именно выбранный пункт списка.
        const UsbKeyItem *selected_key = nullptr;
        for (const UsbKeyItem &item : std::as_const(key_items)) {
            if (item.label == selected_label) {
                selected_key = &item;
                break;
            }
        }

        if (!selected_key) {
            warning_message_box(QString::fromUtf8("Ошибка ключа."),
                                QString::fromUtf8("Выбранный ключ не найден на носителе. "
                                                  "Проверьте, что USB-токен подключён."));
            g_use_usb_token = false;
            return;
        }

        const UsbToken &token = tokens.at(selected_key->token_index);
        const char *src_ptr = token.data.constData();

        std::copy_n(src_ptr, 8, reinterpret_cast<char *>(&result.storage.first));
        std::copy_n(src_ptr + 8, 8, reinterpret_cast<char *>(&result.storage.second));

        std::copy_n(src_ptr + 16, 8, reinterpret_cast<char *>(&result.encryption.first));
        std::copy_n(src_ptr + 24, 8, reinterpret_cast<char *>(&result.encryption.second));

        std::copy_n(src_ptr + 32, 8, reinterpret_cast<char *>(&result.inner_encryption.first));
        std::copy_n(src_ptr + 40, 8, reinterpret_cast<char *>(&result.inner_encryption.second));

        // В токене и при замене сохраняется исходное отображаемое имя,
        // без добавленного для списка имени файла.
        result.key_name = selected_key->key_name;
        selected_usb_key_path = token.file_path;
    } // use usb token

    // Запоминаем способ открытия: при неудаче с токеном предложим фразу.
    mUsedUsbToken = g_use_usb_token;
    if (g_use_usb_token) {
        mUsedUsbKeyPath = selected_usb_key_path;
        mUsedUsbKeyName = result.key_name;
    } else {
        mUsedUsbKeyPath.clear();
        mUsedUsbKeyName.clear();
    }

    storage_manager->BeforeUpdate();
    {
        lfsr_hash::u128 hash = utils_global::gen_hash_for_pass_gen(textBytes.view(), std::random_device{}(),
                                                                   hash_mode); // каждый раз разный
        utils_global::fill_key_by_hash128(hash);
        utils::clear_lfsr_hash(hash);
    }
    {
        // Для USB-ключа имя хранилища берётся из хэшей токена, для фразы —
        // уже вычислено выше (и по нему проверялось существование файла).
        if (g_use_usb_token) {
            // Токен хранит хэши, вычисленные в том режиме, в котором создавался
            // ключ, поэтому имя проверяем во всех поддерживаемых режимах.
            const QString v5_name = utils_global::generate_storage_name(result.storage, HashMode::V5);
            const QString v4_name = utils_global::generate_storage_name(result.storage, HashMode::V4);

            QString found_name;
            HashMode found_mode = HashMode::V5;
            if (storage_exists(v5_name)) {
                found_name = v5_name;
                found_mode = HashMode::V5;
            } else if (storage_exists(v4_name)) {
                found_name = v4_name;
                found_mode = HashMode::V4;
            }

            if (!found_name.isEmpty()) {
                storage_name = found_name;
                // Имя могло остаться старым после конвертации на месте —
                // режим содержимого определяется меткой версии в файле.
                const QString label = storage_manager->ReadVersionLabel(found_name);
                hash_mode = utils_global::is_known_version_label(label) ? utils_global::hash_mode_from_label(label)
                                                                        : found_mode;
            } else if (storage_manager->ConvertedBackupExists(v5_name)
                       || storage_manager->ConvertedBackupExists(v4_name) || storage_manager->AnyStorageExists()) {
                // Токен не нашёл ни старое имя, ни новое, но в каталоге есть
                // хранилище (например, база уже переведена в v5, а ключ
                // помнит старые хэши). Не создаём пустую базу — предлагаем
                // заменить ключ и ввести мастер-фразу.
                utils::clear_lfsr_hash(result.storage);
                utils::clear_lfsr_hash(result.encryption);
                utils::clear_lfsr_hash(result.inner_encryption);
                handle_stale_usb_key(QString::fromUtf8(
                    "Хранилище уже переведено в новый формат, и этот USB-ключ к нему больше не подходит."));
                return;
            } else {
                // Хранилища на этом компьютере ещё нет — создадим новое
                // в актуальном формате.
                hash_mode = HashMode::V5;
                storage_name = v5_name;
            }
        }

        storage_manager->SetHashMode(hash_mode);
        // Точная версия v4.* уточнится при чтении файла; здесь нужен
        // корректный режим на случай сохранения до загрузки.
        storage_manager->SetVersionLabel(utils_global::version_label_for_mode(hash_mode));
        storage_manager->SetName(storage_name);
        storage_manager->SetTmpName(storage_name);
    }
    {
        lfsr_hash::u128 hash_enc =
            g_use_usb_token ? result.encryption
                            : utils_global::gen_hash_for_encryption(textBytes.view(), hash_mode); // на usb-токен
        lfsr_rng::STATE state = utils::fill_state_by_hash(hash_enc);
        watcher_seed_enc_gen.setFuture(password::worker->seed(state));
        watcher_seed_dec_gen.setFuture(password::worker->seed(state));

        lfsr_hash::u128 hash_enc_inner =
            g_use_usb_token ? result.inner_encryption
                            : utils_global::gen_hash_for_inner_encryption(textBytes.view(), hash_mode); // на usb-токен
        lfsr_rng::STATE state_inner = utils::fill_state_by_hash(hash_enc_inner);
        watcher_seed_enc_inner_gen.setFuture(password::worker->seed(state_inner));
        watcher_seed_dec_inner_gen.setFuture(password::worker->seed(state_inner));

        utils::clear_lfsr_hash(hash_enc);
        utils::clear_lfsr_hash(hash_enc_inner);
        utils::clear_lfsr_rng_state(state);
        utils::clear_lfsr_rng_state(state_inner);

        watcher_seed_enc_gen.waitForFinished();
        watcher_seed_dec_gen.waitForFinished();
        watcher_seed_enc_inner_gen.waitForFinished();
        watcher_seed_dec_inner_gen.waitForFinished();

        storage_manager->SetEncGammaGenerator(watcher_seed_enc_gen.result());
        storage_manager->SetDecGammaGenerator(watcher_seed_dec_gen.result());
        storage_manager->SetEncInnerGammaGenerator(watcher_seed_enc_inner_gen.result());
        storage_manager->SetDecInnerGammaGenerator(watcher_seed_dec_inner_gen.result());
    }
    storage_manager->AfterUpdate();
    if (g_new_storage_with_transfer_mode && storage_manager->WasUpdated()) {
        const QTableWidget *const table = ui->tableWidget;
        storage_manager->SaveToStorage(table);
        g_new_storage_with_transfer_mode = false;
    }

    // 1. Локальный защищённый буфер мастер-фразы затирается деструктором.
    // 2. БЕЗОПАСНО зануляем содержимое хэшей внутри глобального вектора.
    for (UsbToken &token : *g_usb_hashes) {
        utils::erase_bytes(token.data);
        token.file_path.clear();
    }

    // 3. Полностью сбрасываем сам глобальный контейнер, чтобы он освободил память кучи.
    g_usb_hashes->clear();
    QVector<UsbToken>().swap(*g_usb_hashes);

    utils::clear_lfsr_hash(result.encryption);
    utils::clear_lfsr_hash(result.inner_encryption);
    utils::clear_lfsr_hash(result.storage);
    emit master_phrase_ready();
}

void Widget::set_master_key()
{
    lfsr_rng::STATE state; // key => state => password generator
    for (int i = 0; i < password::key->N(); ++i) {
        state[i] = static_cast<uint16_t>(password::key->get_key(i));
    }
    watcher_seed_pass_gen.setFuture(password::worker->seed(state));
    password::key->clear();
    utils::clear_lfsr_rng_state(state);
}

void Widget::discard_master_key()
{
    if (g_new_storage_with_transfer_mode) {
        warning_message_box(QString::fromUtf8(""),
                            QString::fromUtf8("Ввод мастер-фразы был отменен. Изменений не будет."));
        utils_global::restore_pin();
    }
    g_new_storage_with_transfer_mode = false;
    password::pass_gen.reset();
}

void Widget::insert_new_password()
{
    // Активный фильтр мог бы скрыть только что добавленную строку.
    ui->searchLineEdit->clear();

    // Новый пароль только что сгенерирован: дата — сегодня, без вопросов.
    QScopedValueRollback<bool> date_guard(mDateManagedByApp, true);

    const int pass_level = ui->cmbbx_password_level->currentIndex();
    QString pswd = utils_global::try_to_get_password(g_current_password_len, pass_level);

    if (pswd.length() < g_current_password_len) {
        utils_global::request_passwords(watcher_passwords, g_current_password_len);
        utils_global::erase_string(pswd);
        pswd = utils_global::try_to_get_password(g_current_password_len, pass_level);
    }

    ui->tableWidget->insertRow(ui->tableWidget->rowCount());
    const int row = ui->tableWidget->rowCount() - 1;

    ui->tableWidget->setItem(row, 0, new QTableWidgetItem(""));

    // Секция пароля: ВНЕДРЕНИЕ CryptoTableItem
    {
        CryptoTableItem *item = new CryptoTableItem(pswd);
        ui->tableWidget->setItem(row, constants::pswd_column_idx, item);
    }

    ui->tableWidget->setItem(row, 2, new QTableWidgetItem(""));

    // Секция даты
    {
        QString date = QDate::currentDate().toString("yyyy.MM.dd");
        QTableWidgetItem *item = new QTableWidgetItem();
        item->setText(date);
        ui->tableWidget->setItem(row, constants::date_column_idx, item);
    }

    // Задаем фиксированную ширину вместо resizeColumnToContents
    ui->tableWidget->setColumnWidth(constants::pswd_column_idx, 200);

    // Убираем отсюда жесткие ресайзы, так как HeaderView::Stretch в макросе
    // теперь сам автоматически растягивает комментарии на всю оставшуюся ширину окна.
    ui->tableWidget->scrollToBottom();
    ui->btn_generate->setEnabled(true);
    ui->btn_generate->setFocus();

    this->is_modified = true;
    emit row_inserted();

    utils_global::erase_string(pswd);
}

void Widget::on_btn_generate_clicked()
{
    if (!watcher_seed_pass_gen.isFinished()) {
        qDebug() << "Rejected: PRNG is not initialized yet!";
        return;
    }
    if (constants::num_of_passwords < 1) {
        qDebug() << "Rejected: not correct password length!";
        return;
    }

    // КРИТИЧЕСКАЯ ЗАЩИТА: Сначала проверяем, что shared_ptr вообще создан в куче,
    // и только потом безопасно вызываем метод через ->
    if (!password::pass_gen || !password::pass_gen->is_succes()) {
        qDebug() << "Rejected: set the master phrase first or pass_gen is null!";
        return;
    }

    ui->btn_generate->setEnabled(false);
    emit passwords_ready();
}

void Widget::on_spbx_pass_len_valueChanged(int arg1)
{
    g_current_password_len = arg1 - (arg1 % constants::password_len_step);
}

void Widget::on_spbx_pass_len_editingFinished()
{
    if (ui->spbx_pass_len->value() != g_current_password_len)
        ui->spbx_pass_len->setValue(g_current_password_len);
}

void Widget::tableWidget_customContextMenuRequested(const QPoint &pos)
{
    // Получаем индекс по координатам клика
    QModelIndex index = ui->tableWidget->indexAt(pos);

    // Привязываем элемент, по которому кликнули (будет nullptr, если клик по пустому месту)
    pointers::selected_context_table_item =
        index.isValid() ? ui->tableWidget->item(index.row(), index.column()) : nullptr;

    // Если кликнули по пустому месту И в таблице вообще ничего не выбрано — меню не показываем
    if (!pointers::selected_context_table_item && !ui->tableWidget->currentItem()) {
        return;
    }

    QMenu menu(this);

    if (pointers::selected_context_table_item) {
        // Кликнули точно по ячейке: доступны копирование и удаление
        menu.addAction(copyAct);
        menu.addAction(removeAct);

        // Если это колонка с паролем — добавляем спец-действия
        if (pointers::selected_context_table_item->column() == constants::pswd_column_idx) {
            menu.addSeparator(); // Визуальный разделитель для красоты
            menu.addAction(updatePassAct);
            menu.addAction(showPassAct);
            menu.addAction(showPassDateAct);
        }
    } else {
        // Кликнули по пустому месту таблицы, но какая-то строка до этого была выделена
        if (ui->tableWidget->currentItem()->isSelected()) {
            menu.addAction(removeAct);
        }
    }

    // Показываем меню, если в него добавился хоть один экшен
    if (!menu.actions().isEmpty()) {
        menu.exec(ui->tableWidget->viewport()->mapToGlobal(pos));
    }

    // Меню закрыто (выбран экшен, Esc или клик мимо) — указатель больше не нужен.
    // Все обработчики, которым он был нужен, уже отработали синхронно внутри exec().
    pointers::selected_context_table_item = nullptr;
}

// Записывает дату изменения пароля, не порождая новых сигналов таблицы:
// иначе изменение ячейки даты сбивает фокус у поля ввода пароля.
void Widget::set_password_date(int row, const QString &date)
{
    auto *date_item = ui->tableWidget->item(row, constants::date_column_idx);
    if (!date_item) {
        return;
    }

    const QSignalBlocker blocker(ui->tableWidget);
    if (date_item->text() != date) {
        date_item->setText(date);
    }
    highlight_pswd(ui->tableWidget, row, QDate::currentDate());
}

// true, если вставляемый пароль только что скопирован из ячейки этого же
// хранилища; в source_date возвращается дата строки-источника.
bool Widget::clipboard_source_date(const QString &pasted, QString &source_date) const
{
    auto *timer = this->findChild<QTimer *>("clipboard_timer");
    if (!timer || !timer->isActive()) {
        return false;
    }

    const auto source_index = timer->property("pIndex").value<QPersistentModelIndex>();
    if (!source_index.isValid() || source_index.column() != constants::pswd_column_idx) {
        return false;
    }

    // В буфере обмена должно лежать именно скопированное значение...
    QString clipboard_text = QApplication::clipboard()->text();
    const bool clipboard_matches = (clipboard_text == pasted);
    utils::erase_string(clipboard_text);
    if (!clipboard_matches) {
        return false;
    }

    // ...и оно всё ещё должно совпадать с паролем строки-источника:
    // если его успели изменить, дату оттуда брать нельзя.
    QTableWidgetItem *source_item = ui->tableWidget->item(source_index.row(), source_index.column());
    if (!source_item) {
        return false;
    }

    const auto *source_crypto = as_crypto_item(source_item);
    if (!source_crypto || source_crypto->secret() != pasted) {
        return false;
    }

    if (auto *source_date_item = ui->tableWidget->item(source_index.row(), constants::date_column_idx)) {
        source_date = source_date_item->text();
    } else {
        source_date.clear();
    }
    return true;
}

void Widget::handle_password_date_change(QTableWidgetItem *pswd_item)
{
    const int row = pswd_item->row();
    auto *date_item = ui->tableWidget->item(row, constants::date_column_idx);
    if (!date_item) {
        return;
    }

    const QString today = QDate::currentDate().toString("yyyy.MM.dd");

    // Программная замена пароля (генератор, «Обновить пароль»): дата ставится
    // без вопросов.
    if (mDateManagedByApp) {
        set_password_date(row, today);
        return;
    }

    // Пароль скопирован из строки этого же хранилища — дата едет вместе с ним.
    // Пустую дату не переносим: в источнике её просто нет.
    QString pasted;
    if (const auto *crypto = as_crypto_item(pswd_item))
        pasted = crypto->secret();
    QString source_date;
    const bool from_clipboard = clipboard_source_date(pasted, source_date);
    utils::erase_string(pasted);
    if (from_clipboard) {
        if (!source_date.isEmpty()) {
            set_password_date(row, source_date);
        }
        return;
    }

    const QString old_date = date_item->text();
    set_password_date(row, today);

    // Прежней даты нет или она сегодняшняя — спрашивать не о чем.
    if (old_date.isEmpty() || old_date == today) {
        return;
    }

    // Диалог показываем после завершения редактирования ячейки: модальное
    // окно внутри setModelData() ломает фокус таблицы. Дата уже стоит
    // сегодняшняя, поэтому при закрытии диалога ничего не теряется.
    const QPersistentModelIndex date_index(ui->tableWidget->model()->index(row, constants::date_column_idx));
    QTimer::singleShot(0, this, [this, date_index, old_date, today]() {
        auto *date_item = date_index.isValid() ? ui->tableWidget->item(date_index.row(), date_index.column()) : nullptr;
        // Пока диалог ждал, строку могли удалить или дату — изменить.
        if (!date_item || date_item->text() != today) {
            return;
        }

        QMessageBox mb(QMessageBox::Question, tr("Дата изменения пароля"),
                       tr("Пароль изменён. Оставить прежнюю дату (%1) или поставить "
                          "сегодняшнюю (%2)?")
                           .arg(old_date, today),
                       QMessageBox::NoButton, this);
        auto *keep_button = mb.addButton(tr("Оставить прежнюю"), QMessageBox::AcceptRole);
        auto *today_button = mb.addButton(tr("Поставить сегодняшнюю"), QMessageBox::DestructiveRole);
        mb.setDefaultButton(today_button);
        today_button->setFocus();
        mb.exec();

        if (mb.clickedButton() == keep_button) {
            set_password_date(date_index.row(), old_date);
        }
    });
}

void Widget::tableWidget_itemChanged(QTableWidgetItem *item)
{
    if (!item || g_table_is_loading) {
        return;
    }

    if (item->column() == constants::pswd_column_idx) {
        handle_password_date_change(item);
    }
    // Взводим флаг изменений
    this->is_modified = true;

    // При активном поиске правка могла снять или восстановить соответствие
    // строки запросу. Пересчитываем видимость после завершения редактирования,
    // чтобы не прятать строку прямо из-под открытого редактора ячейки.
    if (!ui->searchLineEdit->text().isEmpty()) {
        QTimer::singleShot(0, this, [this]() { apply_filter(); });
    }
}

bool Widget::save_to_store()
{
    const QTableWidget *const table = ui->tableWidget;
    // Возвращаем результат выполнения
    return storage_manager->SaveToStorage(table);
}

bool Widget::load_storage()
{
    // Содержимое таблицы заменяется целиком — старый запрос к новым данным
    // не относится. Заодно стираем возможный фрагмент пароля из поля поиска.
    ui->searchLineEdit->clear();

    QTableWidget *const table = ui->tableWidget;
    clear_table(table);
    TableLoadingRAII lock;
    const auto loading_status = storage_manager->LoadFromStorage(table);
    qDebug() << "Loading status: " << int(loading_status);
    bool try_load_from_backup = false;
    bool was_failure = false;
    bool loaded_ok = false;
    // Открытие USB-ключом может не подойти (например, база была переведена
    // в новый формат, а токен хранит старые хэши). Тогда предложим фразу.
    const bool usb_attempt = mUsedUsbToken;
    switch (loading_status) {
    case Loading_Errors::OK:
    case Loading_Errors::EMPTY_TABLE:
        loaded_ok = true;
        break;
    case Loading_Errors::TABLE_IS_NOT_EMPTY:
        // Контракт нарушен: загружать можно только в пустую таблицу.
        // Раньше этот код попадал в группу "OK" и молча игнорировался.
        qWarning() << "LoadFromStorage: table is not empty, loading aborted.";
        critical_message_box(QString::fromUtf8("Ошибка загрузки хранилища."),
                             QString::fromUtf8("Внутренняя ошибка: таблица не была очищена "
                                               "перед загрузкой. Данные не загружены."));
        return false;
    case Loading_Errors::NEW_STORAGE:
        try_load_from_backup = true;
        break;
    case Loading_Errors::CANNOT_BE_OPENED:
    case Loading_Errors::CRC_FAILURE:
    case Loading_Errors::UNRECOGNIZED:
        if (!usb_attempt) {
            warning_message_box(
                QString::fromUtf8("Ошибка загрузки хранилища."),
                QString::fromUtf8(
                    "Не удалось загрузить/распознать основное хранилище: \
                                            данные будут загружены из резервной копии."));
        }
        try_load_from_backup = true;
        was_failure = true;
        break;
    case Loading_Errors::EMPTY_ENCRYPTION:
        critical_message_box(QString::fromUtf8("Ошибка шифрования."),
                             QString::fromUtf8("Неизвестная ошибка шифрования."));
        storage_manager->SetName("");
        return false;
        break;
    case Loading_Errors::EMPTY_STORAGE:
        critical_message_box(QString::fromUtf8("Ошибка имени хранилища."),
                             QString::fromUtf8("Пустое хранилище: не удалось сформировать имя хранилища."));
        storage_manager->SetName("");
        return false;
        break;
    case Loading_Errors::UNKNOWN_FORMAT:
        critical_message_box(QString::fromUtf8("Ошибка формата."), QString::fromUtf8("Неизвестная версия формата."));
        storage_manager->SetName("");
        return false;
        break;
    default:
        critical_message_box(QString::fromUtf8("Ошибка обработки результата загрузки."),
                             QString::fromUtf8("Неизвестный тип результата загрузки хранилища."));
        storage_manager->SetName("");
        return false;
        break;
    }
    if (try_load_from_backup) {
        TableLoadingRAII lock;
        const auto loading_status_backup = storage_manager->LoadFromStorage(table, FileTypes::BACKUP);
        qDebug() << "Backup loading status: " << int(loading_status_backup);
        switch (loading_status_backup) {
        case Loading_Errors::OK:
        case Loading_Errors::EMPTY_TABLE:
            loaded_ok = true;
            warning_message_box(QString::fromUtf8("Загрузка из резервного хранилища."),
                                QString::fromUtf8("Данные загружены из резервной копии."));
            break;
        case Loading_Errors::TABLE_IS_NOT_EMPTY:
            qWarning() << "Backup load: table is not empty, loading aborted.";
            critical_message_box(QString::fromUtf8("Ошибка загрузки резервной копии."),
                                 QString::fromUtf8("Внутренняя ошибка: таблица не была очищена "
                                                   "перед загрузкой резервной копии."));
            return false;
        case Loading_Errors::NEW_STORAGE:
            if (!was_failure && !storage_manager->TmpFileIsExist()) {
                information_message_box(QString::fromUtf8("Успех."), QString::fromUtf8("Создано новое хранилище."));
            } else if (storage_manager->TmpFileIsExist()) {
                storage_manager->SetTryToLoadFromTmp();
                return true;
            }
            break;
        case Loading_Errors::CANNOT_BE_OPENED:
        case Loading_Errors::CRC_FAILURE:
        case Loading_Errors::UNRECOGNIZED:
            storage_manager->SetName("");
            if (usb_attempt) {
                // Токен мог быть создан для старой базы: после
                // автоконвертации его legacy-хэши уже не подходят.
                // Предлагаем заменить ключ и переходим к мастер-фразе.
                handle_stale_usb_key(QString::fromUtf8("Не удалось открыть хранилище этим USB-ключом: "
                                                       "возможно, база была переведена в новый формат."));
            } else {
                warning_message_box(QString::fromUtf8("Ошибка загрузки хранилища."),
                                    QString::fromUtf8("Ошибка при загрузки файла из резервной копии."));
            }
            return false;
            break;
        case Loading_Errors::EMPTY_ENCRYPTION:
            critical_message_box(QString::fromUtf8("Ошибка шифрования."),
                                 QString::fromUtf8("Неизвестная ошибка шифрования."));
            storage_manager->SetName("");
            return false;
            break;
        case Loading_Errors::EMPTY_STORAGE:
            critical_message_box(
                QString::fromUtf8("Ошибка имени хранилища."),
                QString::fromUtf8("Пустое резервное хранилище: не удалось сформировать имя хранилища."));
            storage_manager->SetName("");
            return false;
            break;
        case Loading_Errors::UNKNOWN_FORMAT:
            critical_message_box(QString::fromUtf8("Ошибка формата."),
                                 QString::fromUtf8("Неизвестная версия формата в резервном хранилище."));
            storage_manager->SetName("");
            return false;
            break;
        default:
            critical_message_box(QString::fromUtf8("Ошибка обработки результата загрузки."),
                                 QString::fromUtf8("Неизвестный тип результата загрузки резервного хранилища."));
            storage_manager->SetName("");
            return false;
            break;
        }
    }

    // Данные успешно прочитаны. Если база старая и открыта по мастер-фразе,
    // сразу переводим её в исправленный формат (на месте, с копией .bak).
    if (loaded_ok) {
        convert_legacy_storage();
        // База могла быть сконвертирована раньше, но остаться под старым
        // именем — приводим имя к текущему формату.
        migrate_storage_name();
    }
    return true;
}

void Widget::convert_legacy_storage()
{
    // Ровно одна попытка на открытие: при сбое (нет места, файл занят)
    // продолжаем работать в старом формате, ничего не теряя.
    if (!mConversionPending)
        return;
    mConversionPending = false;

    // Конвертация возможна только для базы, открытой по мастер-фразе:
    // v5-ключи выводятся из неё, а у USB-токена есть лишь сохранённые
    // хэши. Проверка IsV5Hash отсекает уже сконвертированную базу.
    if (storage_manager->IsV5Hash())
        return;

    // Готовим генераторы так же, как при обычном открытии базы v5.
    const auto make_gen = [](const lfsr_hash::u128 &hash) {
        lfsr_rng::STATE state = utils::fill_state_by_hash(hash);
        auto future = password::worker->seed(state);
        utils::clear_lfsr_rng_state(state);
        future.waitForFinished();
        return future.result();
    };

    auto enc = make_gen(mConversionEnc);
    auto dec = make_gen(mConversionEnc);
    auto enc_inner = make_gen(mConversionInner);
    auto dec_inner = make_gen(mConversionInner);

    const QTableWidget *const table = ui->tableWidget;
    const bool converted = storage_manager->ConvertToCurrentFormat(table, enc, dec, enc_inner, dec_inner);

    // Хэши исправленного формата больше не нужны — затираем их.
    utils::clear_lfsr_hash(mConversionEnc);
    utils::clear_lfsr_hash(mConversionInner);

    if (converted) {
        mStorageConverted = true;
        qDebug() << "Storage converted to" << storage_manager->VersionLabel();
    } else {
        qWarning() << "Storage conversion skipped, staying in legacy format.";
    }
}

void Widget::migrate_storage_name()
{
    // Без мастер-фразы (USB-токен) fixed-имя не вычислить — оставляем как есть.
    if (mFixedStorageName.isEmpty())
        return;

    // Переименовываем только базу, содержимое которой уже в актуальном
    // формате v5 (любая минорная версия — один формат).
    const QString version = storage_manager->VersionLabel();
    if (!version::is_v5_label(version))
        return;

    if (storage_manager->Name() == mFixedStorageName)
        return;

    // Не занимаем имя, под которым уже лежит другая база.
    if (storage_manager->FileIsExist(mFixedStorageName) || storage_manager->BackupFileIsExist(mFixedStorageName)) {
        qWarning() << "Rename skipped: fixed storage name is already in use";
        return;
    }

    if (storage_manager->RenameStorage(mFixedStorageName)) {
        mStorageRenamed = true;
        qDebug() << "Storage renamed to" << mFixedStorageName;
    } else {
        qWarning() << "Storage rename skipped, keeping the legacy name.";
    }
}

void Widget::btn_recover_from_backup_clicked()
{
    if (!question_message_box(tr("Восстановление текущей таблицы."),
                              tr("Вы действительно хотите восстановить таблицу из текущего хранилища?"
                                 "После успешного ввода пин-кода текущая таблица будет перезаписана."))) {
        return;
    }
    MyDialog<constants::pin_code_len> dialog;
    int result = dialog.exec();
    if (result == QDialog::Accepted) {
        ;
    } else {
        return;
    }
    PinCode pin{dialog.get_secure_pin()};
    dialog.clear_pin();
    const bool pin_ok = utils_global::check_pin(pin);
    pin.clear();
    if (!pin_ok) {
        show_pin_failure(QString::fromUtf8("Изменений не будет."));
        return;
    }

    const QTableWidget *const ro_table = ui->tableWidget;
    const bool save_to_temporary_file = true;
    storage_manager->SaveToStorage(ro_table, save_to_temporary_file);

    load_storage();

    if (storage_manager->IsTryToLoadFromTmp()) {
        // Аварийная отмена восстановления.
        warning_message_box(QString::fromUtf8("Ошибка хранилища."),
                            QString::fromUtf8("Таблица будет возвращена к исходному состоянию."));
        QTableWidget *const table = ui->tableWidget;
        clear_table(table);
        TableLoadingRAII lock;
        const auto loading_status_revert = storage_manager->LoadFromStorage(table, FileTypes::TEMPORARY);
        qDebug() << "Revert: loading status: " << int(loading_status_revert);
        if (loading_status_revert != Loading_Errors::OK) {
            critical_message_box(QString::fromUtf8("Ошибка хранилища."),
                                 QString::fromUtf8("Невосстановимая ошибка. Восстановите файл хранилища из Вашей копии"
                                                   "и перезапустите программу."));
            storage_manager->SetName("");
        } else {
            this->is_modified = false;
        }
    } else {
        this->is_modified = true;
    }
    emit table_changed();
}

void Widget::btn_new_storage_with_transfer_clicked()
{
    if (!question_message_box(
            tr("Создание нового хранилища с переносом данных."),
            tr("Вы действительно хотите создать новое хранилище и скопировать туда текущую таблицу?"))) {
        return;
    }

    MyDialog<constants::pin_code_len> dialog(QString::fromUtf8("Введите новый PIN-код"));
    int result = dialog.exec();
    if (result == QDialog::Accepted) {
        ;
    } else {
        warning_message_box(QString::fromUtf8(""), QString::fromUtf8("Ввод пин-кода был отменен. Изменений не будет."));
        return;
    }
    PinCode pin{dialog.get_secure_pin()};
    dialog.clear_pin();
    if (pin.length() != constants::pin_code_len) {
        QMessageBox mb(QMessageBox::Critical, QString::fromUtf8("Ошибка PIN-кода"),
                       QString::fromUtf8("PIN-код должен быть числом из %1 цифр").arg(constants::pin_code_len));
        mb.exec();
        return;
    }

    g_new_storage_with_transfer_mode = true;
    utils_global::back_up_pin();
    utils_global::set_global_pin(pin);
    pin.clear();

    warning_message_box(QString::fromUtf8(""),
                        QString::fromUtf8("После ввода новой мастер-фразы будет активировано новое хранилище."
                                          "Однако, старое при этом будет доступно. Вы можете его удалить вручную."
                                          "Если фраза введена не будет, то изменений не произойдет."));

    update_master_phrase();
}

void Widget::btn_create_usb_key_clicked()
{
    MyDialog<constants::pin_code_len> dialog;
    int result = dialog.exec();
    if (result == QDialog::Accepted) {
        ;
    } else {
        return;
    }
    PinCode pin{dialog.get_secure_pin()};
    dialog.clear_pin();
    const bool pin_ok = utils_global::check_pin(pin);
    pin.clear();
    if (!pin_ok) {
        show_pin_failure();
        return;
    }

    const QString key_name = ask_usb_key_name(this, QString::fromUtf8("Дефолтный ключ"));
    if (key_name.isEmpty())
        return;

    warning_message_box(
        QString::fromUtf8(""),
        QString::fromUtf8("Подготовьте usb-носитель. После подтверждения мастер-фразы будет предложено"
                          "окно выбора usb-носителя. Если фраза введена не будет, то ничего не произойдет."));

    // Раньше здесь подменялся обработчик сигнала закрытия окна мастер-фразы.
    // Теперь диалог модальный и возвращает результат напрямую — порядок
    // действий виден в одном месте, без goto и восстановления сигналов.
    security::SecureByteArray textBytes = ask_master_phrase();
    if (textBytes.isEmpty()) {
        warning_message_box(QString::fromUtf8(""),
                            QString::fromUtf8("Ввод мастер-фразы был отменён. Изменений не будет."));
        return;
    }

    // Режим содержимого: после автоконвертации база зашифрована уже
    // v5-ключами, даже если имя файла осталось старым.
    const HashMode content_mode = storage_manager->GetHashMode();

    // Storage-хэш должен давать имя активного файла. Имя зависит от режима,
    // в котором создавалась база, поэтому проверяем оба поддерживаемых режима.
    auto hash_storage_v5 = utils_global::gen_hash_for_storage(textBytes.view(), HashMode::V5);
    auto hash_storage_v4 = utils_global::gen_hash_for_storage(textBytes.view(), HashMode::V4);
    const QString active_name = storage_manager->Name();

    lfsr_hash::u128 hash_storage{0, 0};
    bool name_found = false;
    if (utils_global::generate_storage_name(hash_storage_v5, HashMode::V5) == active_name) {
        hash_storage = hash_storage_v5;
        name_found = true;
    } else if (utils_global::generate_storage_name(hash_storage_v4, HashMode::V4) == active_name) {
        hash_storage = hash_storage_v4;
        name_found = true;
    }

    utils::clear_lfsr_hash(hash_storage_v5);
    utils::clear_lfsr_hash(hash_storage_v4);

    if (!name_found) {
        // Ключ создаётся только для активного хранилища: иначе на носитель
        // попали бы хэши от другой (опечатанной) мастер-фразы.
        critical_message_box(QString::fromUtf8("Ошибка ввода"), QString::fromUtf8("Неверная мастер-фраза"));
        return;
    }

    auto hash_enc = utils_global::gen_hash_for_encryption(textBytes.view(), content_mode);
    auto hash_inn_enc = utils_global::gen_hash_for_inner_encryption(textBytes.view(), content_mode);

    const QString file_name = active_name + QStringLiteral(".enc");

    QByteArray data = build_usb_key_payload(hash_storage, hash_enc, hash_inn_enc, key_name);

    utils::clear_lfsr_hash(hash_storage);
    utils::clear_lfsr_hash(hash_enc);
    utils::clear_lfsr_hash(hash_inn_enc);

    {
        auto stack_pin_bytes = utils_global::get_global_pin_decrypted();
        std::string_view pin_view(stack_pin_bytes.constData(), static_cast<size_t>(stack_pin_bytes.size()));

        UsbStorages usb_storages{pin_view, file_name, data};

        usb_storages.setWindowModality(Qt::ApplicationModal);
        usb_storages.setAttribute(Qt::WA_DeleteOnClose, false);

        usb_storages.show();
        usb_storages.raise();
        usb_storages.activateWindow();
        usb_storages.setFocus();

        QEventLoop loop;
        QObject::connect(&usb_storages, &UsbStorages::sig_finished, &loop, &QEventLoop::quit);
        loop.exec();
    }

    utils::erase_bytes(data);
}

void Widget::btn_clear_table_clicked()
{
    if (!question_message_box(tr("Очистка текущей таблицы."),
                              tr("Вы действительно хотите очистить текущую таблицу? После успешного"
                                 "ввода пин-кода текущая таблица будет очищена. В случае необходимости"
                                 "ее можно восстановить из текущего хранилища, не закрывая приложения."))) {
        return;
    }
    MyDialog<constants::pin_code_len> dialog;
    int result = dialog.exec();
    if (result == QDialog::Accepted) {
        ;
    } else {
        return;
    }
    PinCode pin{dialog.get_secure_pin()};
    dialog.clear_pin();
    const bool pin_ok = utils_global::check_pin(pin);
    pin.clear();
    if (!pin_ok) {
        show_pin_failure(QString::fromUtf8("Изменений не будет."));
        return;
    }
    ui->searchLineEdit->clear();
    clear_table(ui->tableWidget);
    this->is_modified = true;
    emit table_changed();
}

void Widget::apply_filter()
{
    QTableWidget *const table = ui->tableWidget;
    if (!table) {
        return;
    }

    const QString query = ui->searchLineEdit->text().trimmed();
    const bool filtering = !query.isEmpty();

    int matched = 0;
    for (int row = 0; row < table->rowCount(); ++row) {
        const bool visible = !filtering || row_matches_query(table, row, query);
        table->setRowHidden(row, !visible);
        if (visible) {
            ++matched;
        }
    }

    // Показываем, сколько записей осталось после фильтра.
    const int total = table->rowCount();
    if (filtering) {
        ui->lbl_number_of_rows->setText(QString::fromUtf8("Количество записей: %1 из %2").arg(matched).arg(total));
    } else {
        ui->lbl_number_of_rows->setText(QString::fromUtf8("Количество записей: %1").arg(total));
    }
}

void Widget::update_number_of_rows()
{
    // Число строк меняется при загрузке, вставке и удалении; видимость
    // пересчитываем здесь же, иначе фильтр «съедет» по индексам строк.
    apply_filter();
}

void Widget::highlight_items()
{
    const auto &current_date = QDate::currentDate();
    QTableWidget *const table = ui->tableWidget;
    for (int row = 0; row < table->rowCount(); ++row)
        highlight_pswd(table, row, current_date);
}

void Widget::update_table_info()
{
    ui->tableWidget->sortByColumn(constants::comments_column_idx, Qt::SortOrder::AscendingOrder);
    btn_recover_from_backup->setEnabled(storage_manager->BackupFileIsExist() || storage_manager->FileIsExist());
    btn_new_storage_with_transfer->setEnabled(true);
    btn_clear_table->setEnabled(true);
#if defined(Q_OS_LINUX) || defined(Q_OS_WIN)
    btn_create_usb_key->setEnabled(true);
#endif

    storage_manager->RemoveTmpFile();
    storage_manager->SetTryToLoadFromTmp(false);

    update_number_of_rows();
    highlight_items(); // Подсветить просроченные пароли.
}
