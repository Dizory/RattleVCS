# Локальные шрифты Forge

Имена семейства изменены, чтобы не использовать зарезервированное имя Plex у производных файлов.

- **Forge Instrument Sans**: IBM Plex Sans 3.201, обычный и полужирный 700. Правообладатель IBM Corp., SIL Open Font License 1.1. [Верхнеуровневый репозиторий проекта IBM Plex](https://github.com/IBM/plex); [копия лицензии этого набора](IBM-Plex-OFL.txt).
- **Forge Instrument Mono**: Noto Sans Mono 2.006 (Debian fonts-noto-mono), обычный. Правообладатель Google LLC, SIL Open Font License 1.1 для шрифтов. [Репозиторий проекта Noto](https://github.com/notofonts/latin-greek-cyrillic); [уведомление и лицензия Debian](Noto-OFL.txt).

FontTools преобразовал локальные TTF в WOFF2, оставив латиницу, кириллицу, общую пунктуацию, ряд математических и рамочных символов. Сохранены авторство и лицензия в метаданных. Для других символов используется системный резервный шрифт. Никаких внешних запросов в браузере.

| Исходный локальный файл | SHA-256 исходника | WOFF2 | Байт | SHA-256 WOFF2 |
| --- | --- | --- | ---: | --- |
| IBMPlexSans_400Regular.ttf | 8685116dfbcfa639621631c4af0ad62e52ddeb9979acbec0007ccef2e4801a27 | forge-instrument-sans-regular.woff2 | 56792 | afb2f347dd57e08fe78c697af7b2d4a0535fa459a6f6ba40c72e22b5d049dd17 |
| IBMPlexSans_700Bold.ttf | cf74841e461235ac7205369329b14fd13a126af4c93927f8b287cad9aa6ffaab | forge-instrument-sans-bold.woff2 | 55920 | 17472449c7b71b3a6c951182261d92a8bc8c85e95213e1c41f521f1f97954f06 |
| NotoSansMono-Regular.ttf | 6b692c4b6d15ccf59f1c1fe8d11cb8a92f51960f3e9f1f523781755a3af7e29f | forge-instrument-mono.woff2 | 80400 | 1e6fcdb160b1a200fea22381d8730829529a9dcf27253101430cf1a645e04cac |
