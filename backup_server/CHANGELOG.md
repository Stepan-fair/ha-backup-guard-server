# 0.3.0-rc.2

- Исправлен запуск в HAOS при большом системном лимите tmpfs. Сохранены проверки изоляции, добавлены остановка при росте буфера и ограничение размера отдельного файла Syncthing.
- Выбор часового пояса из браузера, подсказки для готового VPN, переключение порта при выборе режима, выделение кода для ручного копирования и обновление формы после подготовки копии.
- Первое задание учитывается в расписании. Повторное создание в тот же день блокируется.
- HA собирает приложение из базового образа, закреплённого по SHA-256, и исходников этого выпуска.
- Server использует роль backup. Добавлены поиск назначений по защищённым копиям HA, безопасный отказ при конфликте, проверка SHA-256 повторным чтением и запрет удаления в режиме HA. Физический остаток на HDD и UUID в этом режиме недоступны.
- Предварительный выпуск. Нужна проверка на рабочей паре HAOS и отдельное восстановление.

# 0.3.0-rc.1

- Independent Server with administrative Ingress setup and up to eight HA clients.
- Dedicated ext4 share storage, calendar retention, quotas and verified downloads.
- Direct authenticated TLS or embedded WireGuard; bounded transport slots.
- OpenSSL and final security-review fixes.
- Experimental release: native HAOS lifecycle and genuine restoration acceptance remain open.
