"""UI language coverage boundary, shared by server-rendered HTML shells."""
import forge_i18n as i18n

# Existing controller errors are deliberately preserved in Russian when no
# catalog key is declared. Changes to authorization rules are not needed.
_KNOWN_MESSAGES = {
    'Время ожидания истекло.': 'owner.feedback.timeout',
    'Настройки репозитория доступны только владельцу.': 'owner.repo.only_owner',
    'Не удалось изменить запись. Проверьте состояние подписки и токена.': 'owner.feedback.wake_conflict',
    'Нужна действующая сессия владельца и подтверждение формы.': 'owner.feedback.owner_confirm',
    'Нужна действующая сессия владельца.': 'owner.feedback.owner_session',
    'Проверьте выбранный токен, интерфейс, события и подтверждение.': 'owner.feedback.wake_params',
    'Управлять пользователями может только владелец.': 'owner.accounts.only_owner',
    'Хранилище подписок временно недоступно.': 'owner.feedback.wake_unavailable',
    'Ветка изменилась. Обновите страницу и выберите нужную версию.': 'code.stale_archive',
    'Ветка изменилась. Обновите страницу.': 'code.stale_reload',
    'Ветка изменилась. Откройте репозиторий заново.': 'code.stale_tip',
    'Ветка изменилась. Откройте файл заново.': 'history.stale',
    'Ветка не создана. Проверьте имя, текущий коммит и лимит веток.': 'code.branch_rejected',
    'Ветка с таким именем уже есть.': 'code.branch_exists',
    'Для этого профиля репозитория запросы на слияние выключены.': 'pull.disabled_profile',
    'Для этого репозитория скачайте файлы командой git clone.': 'code.zip_help_clone',
    'Загрузка занята. Попробуйте позже.': 'code.download_busy',
    'Загрузка по частям не поддерживается.': 'code.download_no_range',
    'Загрузка превышает лимит. Используйте git clone.': 'code.download_limit',
    'Запрос не выполнен: состояние запроса или веток изменилось, ветки разошлись либо достигнут лимит. Откройте запрос заново.': 'pull.update_rejected',
    'Не все пути можно безопасно сохранить в ZIP. Используйте git clone.': 'code.zip_names',
    'Не удалось открыть репозиторий. Попробуйте снова позже.': 'code.repo_unavailable',
    'Не удалось открыть этот раздел. Попробуйте снова позже.': 'code.section_unavailable',
    'Не удалось подготовить загрузку. Попробуйте позже.': 'code.download_unavailable',
    'Не удалось подтвердить запись. Проверьте ветки перед повтором.': 'code.write_uncertain',
    'Не удалось подтвердить слияние. Проверьте ветку; не повторяйте слияние вслепую.': 'pull.merge_unverified',
    'Поддержка тегов Large Git на сервере выключена. Данные репозитория сохранены.': 'code.tags_paused',
    'Потоковый пилот поддерживает только main.': 'code.only_main_error',
    'Потоковый пилот сейчас выключен. Данные репозитория сохранены.': 'code.pilot_paused',
    'Расширенная история на сервере выключена. Данные репозитория сохранены.': 'code.history_paused',
    'Репозиторий недоступен.': 'code.repo_cannot_open',
    'Файл или ветка не найдены.': 'code.download_missing',
    'Эта версия слишком велика для ZIP. Используйте git clone.': 'code.zip_large',
    'Этот файл или архив нельзя безопасно скачать через браузер. Используйте git clone.': 'code.download_unsafe',
    "Не удалось войти. Проверьте имя и пароль.": "login.invalid",
    "Доступ запрещён.": "error.denied",
    "Страница не найдена.": "error.missing",
    "Проверьте введённые данные.": "error.invalid",
    "Сервис временно недоступен.": "error.unavailable",
    "Обсуждение не изменилось: состояние обновилось или достигнут лимит. Откройте страницу заново.": "discussion.error.conflict",
    "Не удалось обновить задачу: её состояние изменилось или достигнут лимит.": "issue.error.conflict",
    "Ответ не отправлен: выбранный агент не может получить сигнал.": "issue.error.mention",
    "Изменение не сохранено: очередь событий заполнена.": "issue.error.event_limit",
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
