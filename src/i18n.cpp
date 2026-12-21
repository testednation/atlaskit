// See i18n.h. Beginner labels: short, plain words in every language.
#include "i18n.h"
#include <map>

namespace ak {
namespace {

struct Tri { const wchar_t* en; const wchar_t* ru; const wchar_t* he; };

// Main window + centres headings/buttons. Action titles/descriptions stay as
// authored in the profiles (translating 2,529 actions is not this slice).
const std::map<std::wstring, Tri>& table() {
    static const std::map<std::wstring, Tri> t = {
        {L"preview",       {L"Preview", L"Предпросмотр", L"תצוגה מקדימה"}},
        {L"apply_checked", {L"Apply checked", L"Применить отмеченное", L"החל מסומנים"}},
        {L"undo_last",     {L"Undo last run", L"Отменить последний запуск", L"בטל הרצה אחרונה"}},
        {L"status_report", {L"Status report", L"Отчёт о состоянии", L"דוח מצב"}},
        {L"run_everything",{L"Run everything", L"Выполнить всё", L"הרץ הכל"}},
        {L"run_red",       {L"Run red tier", L"Красный уровень", L"הרץ רמה אדומה"}},
        {L"cleanup_disabled",{L"Cleanup disabled", L"Очистить отключённое", L"נקה מושבתים"}},
        {L"tools",         {L"Tools & Presets...", L"Инструменты...", L"כלים והגדרות..."}},
        {L"standby",       {L"Clear Standby RAM", L"Очистить кэш ОЗУ", L"נקה זיכרון מטמון"}},
        {L"cancel_run",    {L"Cancel run", L"Отменить запуск", L"בטל הרצה"}},
        {L"verbose_log",   {L"Verbose log", L"Подробный журнал", L"יומן מפורט"}},
        {L"all_users",     {L"Apply HKCU tweaks to all users", L"Применять HKCU ко всем пользователям", L"החל HKCU על כל המשתמשים"}},
        {L"filter_hint",   {L"Filter actions...", L"Фильтр действий...", L"סנן פעולות..."}},
        {L"all_groups",    {L"All groups", L"Все группы", L"כל הקבוצות"}},
        {L"scan_refresh",  {L"Scan / Refresh", L"Сканировать / Обновить", L"סרוק / רענן"}},
        {L"close",         {L"Close", L"Закрыть", L"סגור"}},
        {L"filter",        {L"Filter:", L"Фильтр:", L"סינון:"}},
        {L"startup_mgr",   {L"Startup Manager...", L"Автозагрузка...", L"מנהל הפעלה..."}},
        {L"cleanup_centre",{L"Cleanup Centre...", L"Центр очистки...", L"מרכז ניקוי..."}},
        {L"app_restore",   {L"App Restore...", L"Восстановление приложений...", L"שחזור אפליקציות..."}},
        {L"registry_orphans",{L"Registry Orphans...", L"Мусор реестра...", L"שאריות רישום..."}},
        {L"context_menu",  {L"Context Menu...", L"Контекстное меню...", L"תפריט הקשר..."}},
        {L"services_auto", {L"Services Auto...", L"Службы: авто...", L"שירותים אוטומטי..."}},
        {L"optimization",  {L"Optimization...", L"Оптимизация...", L"אופטימיזציה..."}},
        {L"restore_points",{L"Restore Points...", L"Точки восстановления...", L"נקודות שחזור..."}},
        {L"tasks_centre",  {L"Scheduled Tasks...", L"Планировщик заданий...", L"משימות מתוזמנות..."}},
        {L"firewall_hosts",{L"Firewall + Hosts...", L"Брандмауэр + Hosts...", L"חומת אש + Hosts..."}},
        {L"disk_analyzer", {L"Disk Analyzer...", L"Анализ диска...", L"מנתח דיסק..."}},
        {L"privacy_dash",  {L"Privacy Dashboard...", L"Панель приватности...", L"לוח פרטיות..."}},
        {L"offline_image", {L"Offline Image...", L"Автономный образ...", L"תמונה לא מקוונת..."}},
        {L"check_update",  {L"Check for Updates", L"Проверить обновления", L"בדוק עדכונים"}},
        {L"about",         {L"About AtlasKit", L"О программе AtlasKit", L"אודות AtlasKit"}},
        {L"language",      {L"Language:", L"Язык:", L"שפה:"}},
        {L"export_settings",{L"Export Settings...", L"Экспорт настроек...", L"ייצא הגדרות..."}},
        {L"import_settings",{L"Import Settings...", L"Импорт настроек...", L"ייבא הגדרות..."}},
        {L"centre_startup",{L"AtlasKit - Startup Manager", L"AtlasKit - Автозагрузка", L"AtlasKit - מנהל הפעלה"}},
        {L"centre_cleanup",{L"AtlasKit - Cleanup Centre", L"AtlasKit - Центр очистки", L"AtlasKit - מרכז ניקוי"}},
        {L"centre_apps",   {L"AtlasKit - Tile App Restore", L"AtlasKit - Восстановление приложений", L"AtlasKit - שחזור אפליקציות"}},
        {L"centre_registry",{L"AtlasKit - Registry Orphan Cleaner (report-first)",
                             L"AtlasKit - Очистка реестра (сначала отчёт)",
                             L"AtlasKit - ניקוי רישום (דוח תחילה)"}},
        {L"centre_context",{L"AtlasKit - Context Menu Manager", L"AtlasKit - Контекстное меню", L"AtlasKit - מנהל תפריט הקשר"}},
        {L"centre_services",{L"AtlasKit - Services Intelligent Configurator",
                              L"AtlasKit - Умная настройка служб",
                              L"AtlasKit - הגדרת שירותים חכמה"}},
        {L"centre_restore",{L"AtlasKit - Restore Point Manager", L"AtlasKit - Точки восстановления", L"AtlasKit - מנהל נקודות שחזור"}},
        {L"centre_tasks",  {L"AtlasKit - Scheduled Tasks", L"AtlasKit - Планировщик заданий", L"AtlasKit - משימות מתוזמנות"}},
        {L"centre_firewall",{L"AtlasKit - Firewall + Hosts", L"AtlasKit - Брандмауэр + Hosts", L"AtlasKit - חומת אש + Hosts"}},
        {L"centre_disk",   {L"AtlasKit - Disk Space Analyzer", L"AtlasKit - Анализ места на диске", L"AtlasKit - מנתח שטח דיסק"}},
        {L"centre_privacy",{L"AtlasKit - Privacy Dashboard", L"AtlasKit - Панель приватности", L"AtlasKit - לוח פרטיות"}},
        {L"item",          {L"Item", L"Элемент", L"פריט"}},
        {L"state_size",    {L"State / Size", L"Состояние / Размер", L"מצב / גודל"}},
        {L"detail",        {L"Detail", L"Подробности", L"פרטים"}},
        {L"target",        {L"Target / Command", L"Цель / Команда", L"יעד / פקודה"}},
        {L"ready",         {L"AtlasKit ready. Preview first, then Apply checked - or Run everything in one pass.",
                             L"AtlasKit готов. Сначала предпросмотр, затем применение отмеченного.",
                             L"AtlasKit מוכן. תצוגה מקדימה תחילה, ואז החל מסומנים."}},
    };
    return t;
}

} // namespace

Lang currentLanguage() {
    std::wstring v = lower(settingGet(L"language", L"en"));
    if (v == L"ru") return Lang::RU;
    if (v == L"he") return Lang::HE;
    return Lang::EN;
}
void setLanguage(Lang lang) { settingPut(L"language", languageCode(lang)); }
const wchar_t* languageCode(Lang lang) {
    switch (lang) { case Lang::RU: return L"ru"; case Lang::HE: return L"he"; default: return L"en"; }
}
bool languageIsRtl(Lang lang) { return lang == Lang::HE; }

std::wstring trIn(Lang lang, const wchar_t* key) {
    auto it = table().find(key);
    if (it == table().end()) return key;
    switch (lang) {
    case Lang::RU: return it->second.ru;
    case Lang::HE: return it->second.he;
    default: return it->second.en;
    }
}
std::wstring tr(const wchar_t* key) { return trIn(currentLanguage(), key); }
int i18nKeyCount() { return (int)table().size(); }

} // namespace ak
