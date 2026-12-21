// AtlasKit 1.24.0 i18n: externalized main-UI strings, EN default + RU + HE.
// CLI stays English (scripts and logs must not change language under a user).
// Strings are wide literals in UTF-8 source; no code-page conversion anywhere,
// so Cyrillic/Hebrew cannot mojibake. Language choice persists in settings.
#pragma once
#include "atlas.h"

namespace ak {

enum class Lang { EN = 0, RU = 1, HE = 2 };

// Current language from the persisted "language" setting (en|ru|he).
Lang currentLanguage();
void setLanguage(Lang lang);            // persists + takes effect for new windows
const wchar_t* languageCode(Lang lang); // L"en" | L"ru" | L"he"
bool languageIsRtl(Lang lang);          // Hebrew: dialogs flip to RTL layout

// Translate a UI key. Unknown keys return the key itself (visible, not silent).
std::wstring tr(const wchar_t* key);
std::wstring trIn(Lang lang, const wchar_t* key);
// Number of translated keys (probe/functest evidence the table is populated).
int i18nKeyCount();

} // namespace ak
