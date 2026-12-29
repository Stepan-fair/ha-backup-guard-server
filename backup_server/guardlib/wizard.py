"""Only fixed labels, flags and counts may enter a shareable diagnostic report."""
import shutil

GB=10**9
PROFILES={1:'Экономный',2:'Стандартный',3:'Расширенный'}


def capacity(policy):
    return 14 if policy['hold'] else policy['keep_local']+1


def recommended(size):
    if type(size) is not int or size<=0:raise ValueError('Invalid backup size')
    return max(1,(3*size+2*GB-1)//(2*GB))


def guide(c,admin):
    e=c['enrollment']
    if c['role']=='client':
        pair=c['pair']
        peer=admin.runtime.peers.get(pair['binding']['pair_id']) if pair and admin.runtime else None
        stage=(0 if not e else 1 if not e['instance_sha256'] else 2 if not pair else
               3 if not peer else 5 if peer['journal'].get('owned') else 4)
        steps=['Подготовка HA','Первая копия','Приглашение','Ответ серверу','Передача','Проверено']
        hint=['Проверьте настройки HA, сохраните комплект и выберите быстрый запуск.',
              'Ожидайте завершения. Приглашение пока не нужно.',
              'Создайте приглашение на Server, затем вставьте его здесь.',
              'Скопируйте ответ, подтвердите на Server. Перезапустите Server, затем Client.',
              'Дождитесь повторного чтения файла на сервере. При обрыве не создавайте дубликат.',
              'Первая копия прошла проверку. Следите за состоянием и местом.'][stage]
        if pair:
            hint+=f" Профиль «{PROFILES[pair['keep_local']]}»."
        policy=c['policy']
        if policy['enable_creation']:
            hint+=f" Ежедневно в {policy['hour']:02d}:{policy['minute']:02d} ({policy['timezone']})."
        elif pair:hint+=' Расписание выключено.'
        if policy['hold']:hint+=' Накопление до 14 файлов без удаления.'
    else:
        steps=['Диск и сеть','Запуск','Подключение','Приём']
        stage=0 if not c['server'] else 1 if not admin.registry else 3 if admin.runtime and admin.runtime.peers else 2
        hint=['Выберите диск и доступный клиенту адрес. Не открывайте порт управления.',
              'Проверьте порт в HA и перезапустите Server.',
              'Сначала подготовьте копию на Client. Выдайте приглашение, затем вставьте ответ.',
              'Проверьте дату архива у каждого клиента. Для нового клиента откройте форму ниже.'][stage]
    return dict(steps=steps,stage=stage,hint=hint)


def diagnose(c,admin):
    checks=[]
    def add(label,value,fix):
        checks.append(dict(label=label,ok=value is True,fix='' if value is True else fix))
    if c['role']=='client':
        try:flags=admin.ha.readiness()
        except Exception:flags={}
        for key,label,fix in [
            ('encrypted','Шифрование','В HA завершите настройку, включите шифрование локальной копии и скачайте аварийный комплект.'),
            ('scope','Состав','Выберите только локальный диск, HA с базой, все приложения и SSL.'),
            ('schedule','Единое расписание','В HA выберите расписание «Никогда». Проверьте другие сервисы перед изменением.'),
            ('retention','Защита оригинала','Отключите автоматическое удаление локальных копий в HA.')]:
            add(label,flags.get(key),fix)
        p=c['policy']
        try:space=shutil.disk_usage('/backup').free>=p['max_backup_bytes']+p['source_reserve_bytes']
        except OSError:space=False
        add('Место для следующей копии',space,'Проверьте свободное место и резерв. Не удаляйте проверяемые архивы.')
        pair=c['pair']
        add('Сопряжение сохранено',pair is not None,'Завершите обмен кодами.')
        peer=admin.runtime.peers.get(pair['binding']['pair_id']) if pair and admin.runtime else None
        try:linked=bool(peer and peer['worker'].channel.current())
        except Exception:linked=False
        add('Подписанное подтверждение связи',linked,'После запуска подождите 3–4 минуты. Проверьте подтверждение на Server, запуск приложений и подключение к сети.')
        add('Есть проверенная копия',bool(peer and peer['journal'].get('owned')),'Дождитесь завершения передачи.')
        add('Ежедневное создание',p['enable_creation'],'Включите создание в настройках клиента и перезапустите приложение.')
        if peer and not p['enable_pruning']:
            add('Свободное место в списке',len(peer['journal'].get('owned'))<capacity(p),
                'Проверьте ограничение количества копий. Для хранилища HA есть режим накопления.')
    else:
        s=c['server']
        try:
            admin._mounts()
            matched=bool(s and any(m['name']==s['mount'] and m['uuid']==s['uuid'] for m in admin.mounts))
        except Exception:matched=False
        add('Выбранное хранилище найдено',matched,'Проверьте диск и контрольную копию. Сверьте физический остаток в HA.')
        peers=list(admin.runtime.peers.values()) if admin.runtime else []
        add('Запущены приёмники',bool(peers),'Завершите сопряжение и перезапустите Server.')
        add('Все запущенные приёмники имеют проверенные копии',
            bool(peers) and all(not p['journal'].get('degraded') and not p['journal'].get('incident')
                and p['store'].receipts() for p in peers),'Проверьте статусы и при необходимости запустите проверку архивов.')
    return dict(message='Диагностика по текущему состоянию. Архивы заново не читаются.',checks=checks)
