"""UI language coverage boundary, shared by server-rendered HTML shells."""
import forge_i18n as i18n

# Existing controller errors are deliberately preserved in Russian when no
# catalog key is declared. Changes to authorization rules are not needed.
_KNOWN_MESSAGES = {
    "Не удалось войти. Проверьте имя и пароль.": "login.invalid",
    "Доступ запрещён.": "error.denied",
    "Страница не найдена.": "error.missing",
    "Проверьте введённые данные.": "error.invalid",
    "Сервис временно недоступен.": "error.unavailable",
    "Вернитесь на главную и попробуйте ещё раз.": "error.retry",
    "Не удалось проверить ветки репозитория.": "search.error_branches",
    "Поиск занят. Попробуйте ещё раз.": "search.busy",
    "Поиск занят. Подождите секунду и повторите.": "search.wait",
    "Не удалось проверить содержимое репозитория.": "search.error_content",
    "Ветка изменилась. Откройте поиск заново.": "search.open_again",
    "Не удалось создать репозиторий: имя занято или достигнут лимит.": "repos.create_failed",
}

_SECTION_TITLES = {
    "Репозитории": "nav.repos",
    "Репозиторий": "nav.repository",
    "Ошибка": "error.title",
    "Доступ": "nav.access",
    "Токены Git": "nav.tokens",
    "Поиск по коду": "repo.search",
    "Запросы на слияние": "repo.pulls",
    "Запрос на слияние": "repo.pull",
    "Задачи": "repo.issues",
    "Задача": "repo.issue",
    "Обсуждения": "repo.discussions",
    "Обсуждение": "repo.discussion",
    "Настройки репозитория": "repo.settings_title",
    "Теги": "repo.large_tags",
}


def message_copy(message):
    key = _KNOWN_MESSAGES.get(message) if isinstance(message, str) else None
    if key:
        return i18n.translate(key), False
    return message, i18n.locale() != "ru"


def section_copy(text):
    key = _SECTION_TITLES.get(text) if isinstance(text, str) else None
    return i18n.translate(key) if key else text
