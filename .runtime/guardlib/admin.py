"""Ingress actions and explicit public views. No private state serialization."""
from datetime import datetime,timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import sqlite3
import threading

from .approval import make_approval
from .configuration import validate_server,initial
from .ha import require
from .network import validate_network
from .pairing import invitation,accept_invitation,read_invitation
from .policy import validate_policy
from .state import Journal,read_regular
from .downloads import Downloads

from .wizard import diagnose,guide,capacity,recommended,PROFILES

GB=10**9
MESSAGES={
    'actual_backup_too_large':'Архив превышает лимит. Увеличьте максимум на Server, перенесите код в настройки Client и перезапустите оба приложения. Существующую копию не удаляйте.',
    'invalid_limit':'Проверьте размер, квоту, выбранного клиента и срок действия кода. Уменьшение максимума здесь недоступно.',
    'source_full':'Недостаточно места на клиенте для копии и свободного резерва. Уменьшите допустимый размер копии только если он действительно меньше, либо освободите место.',
    'receiver_full':'Недостаточно выделенного места на сервере. Новые задания остановлены; история сохранена.',
    'unsafe_ha_settings':'Проверьте настройки копий HA: шифрование, локальный агент, без удаления, расписание «Никогда», HA с базой, все приложения и SSL.',
    'encryption_key_changed':'Ключ шифрования изменился. Автоматические операции остановлены; сохраните новый аварийный комплект и проверьте восстановление.',
    'create_reconciliation':'Результат создания копии пока не подтверждён. Проверьте раздел резервных копий HA; повторное создание автоматически не выполняется.',
    'ha_busy':'Home Assistant выполняет другую операцию с резервными копиями. Дождитесь её завершения.',
    'volume_unavailable':'Выбранный диск отсутствует или изменился. Проверьте его подключение и регистрацию в HA.',
    'pair_identity_changed':'Сохранённая личность приложения не совпадает. Передача остановлена; не удаляйте существующие копии.',
    'local_limit':'Локальные места заняты. Проверьте подтверждение восстановления на обеих сторонах и настройку ротации.',
    'lease_expired':'Нет действующего подтверждения связи с сервером. Передача ожидает восстановления соединения.',
    'receiver_degraded':'Сервер остановил операции после ошибки проверки HDD. Проверьте диск и запустите повторную проверку.',
    'receiver_denied':'Сервер пока не разрешил операцию. Проверьте его состояние, квоту и подтверждение восстановления.',
    'local_changed':'Исходный архив изменился. Передача остановлена; исходные копии не удаляйте.',
}


def public_error(error):
    from .__main__ import code
    return MESSAGES.get(code(error),'Действие остановлено. Данные сохранены; проверьте настройки и доступность Home Assistant.')


def field(key,label,value='',type='text',**kw):return dict(key=key,label=label,value=value,type=type,**kw)
def form(action,title,submit,fields):return dict(action=action,title=title,submit=submit,fields=fields)
def exact(body,fields):
    if type(body) is not dict or body.keys()!=set(fields)|{'action'}:raise ValueError('Invalid action fields')
def number(value):
    if type(value) is not int or not 1<=value<=10**7:raise ValueError('Invalid size')
    return value*GB

def space_hint(path):
    try:return f'Свободно сейчас {shutil.disk_usage(path).free / GB:.1f} ГБ. '
    except OSError:return ''


def progress_text(progress):
    if not progress:return ''
    done,total=progress['confirmed_bytes'],progress['total_bytes']
    return f' Подтверждено {done/10**6:.1f} из {total/10**6:.1f} МБ ({done*100//total}%). Полная проверка архива выполняется отдельно.'


class Admin:
    def __init__(self,configuration,identity,local,ha,stop,*,registry=None,journal=None,open_journal=None):
        self.config,self.identity,self.local,self.ha,self.stop=configuration,identity,local,ha,stop
        self.registry,self.journal,self.open_journal=registry,journal,open_journal
        self.runtime=None;self.issue=None;self.busy=False;self.lock=threading.RLock()
        self.tasks=queue.Queue(1);self.view='main';self.mounts=[];self.last_result=''
        self.restarting=False;self.suggestion=None;self.needs_restart=False
        self.configuration_changed=False
        self.downloads=Downloads();self.stores={};self.volume=None;self.archive_labels={}

    def start(self):
        def run():
            while not self.stop.is_set():
                self.downloads.expire()
                try:fn=self.tasks.get(timeout=1)
                except queue.Empty:fn=None
                if fn is not None:
                    try:fn();self.issue=None
                    except Exception as error:self.issue=public_error(error)
                    finally:
                        with self.lock:self.busy=False
                value=self.config.get()
                e=value['enrollment']
                if value['role']=='client' and e and e['instance_sha256'] is None and 'job_id' in e['job']:
                    try:
                        job=self.ha.enroll_job(e['job'])
                        try:self.suggestion=recommended(self.ha.find_job(job,verify_job=False)['bytes'])
                        except Exception:self.suggestion=None
                        self.config.update(enrollment=dict(job=job,instance_sha256=job['instance_sha256']))
                        self.issue=None
                    except Exception:pass
                self.stop.wait(2)
        t=threading.Thread(target=run,daemon=True);t.start();return t

    def enqueue(self,fn):
        if self.busy:raise ValueError('Operation already running')
        self.busy=True
        try:self.tasks.put_nowait(fn)
        except BaseException:self.busy=False;raise
        return {'message':'Задание принято. Обновите состояние через несколько секунд.'}

    def _identity(self,signer,mode):
        return dict(public_key=signer.public_key,device_id=self.identity['device_id'],
                    wg_public=self.identity['wg_public'] if mode=='wireguard' else None)

    def status(self):
        with self.lock:
            c=self.config.get();role=c['role']
            result=dict(role=role,state='waiting',message=self.issue or ('Выполняется задание…' if self.busy else 'Готово к настройке.'),forms=[],actions=[],clients=[])
            result['actions'].append({'action':'refresh','label':'Обновить состояние'})
            if self.restarting:result['message']='Приложение перезапускается.';return result
            if self.configuration_changed:
                result['message']='Настройки изменены. Прежняя передача остановлена, архивы сохранены. Перезапустите приложение, затем выполните новое сопряжение.'
                result['actions'].append({'action':'restart','label':'Перезапустить приложение'})
                return result
            result['guide']=guide(c,self)
            if self.needs_restart:
                result['guide']['hint']='Настройки сохранены. Для их применения перезапустите приложение кнопкой ниже.'
            result['actions'].append({'action':'diagnose','label':'Проверить настройки'})
            if role=='server':self._server_view(result,c)
            else:self._client_view(result,c)
            result['actions'].append({'action':'restart','label':'Перезапустить приложение'})
            return result

    def _server_view(self,r,c):
        if c['server'] is None or self.view=='settings':
            choices=[dict(value=m['name'],label=m['name']+(' · резервные копии HA' if m['usage']=='backup' else ' · ext4 /share')) for m in self.mounts]
            r['forms'].append(form('configure_server','Настройка сервера','Сохранить настройки',[
                field('mount','Хранилище HA или раздел ext4',choices=choices),
                field('budget_gb','Общий бюджет копий, ГБ',1000,'number'),
                field('reserve_gb','Резерв свободного места, ГБ',50,'number',help=space_hint('/data')+'Для резервных копий HA этот объём также должен оставаться свободным на системном диске после сборки файла.'),
                field('timezone','Часовой пояс календарных копий','UTC'),
                field('mode','Способ соединения','wireguard',choices=[dict(value='wireguard',label='Встроенный WireGuard — UDP'),dict(value='direct',label='Шифрованный TCP — локальная сеть, готовый VPN или прямой доступ')]),
                field('server_host','Адрес сервера со стороны клиента (домен или IP без https:// и порта)'),
                field('port','Внешний порт (UDP: 51820; TCP: 22000)',51820,'number'),
                field('subnet','Подсеть WireGuard','10.203.248.0/24',help='Не должна совпадать с домашними сетями.'),
                field('mtu','WireGuard MTU',1420,'number'),field('keepalive','WireGuard keepalive, секунд',25,'number')]))
            if c['server'] is not None:
                existing=c['server'];fields=r['forms'][-1]['fields']
                values=dict(existing['network'],mount=existing['mount'],budget_gb=existing['budget_bytes']//GB,
                            reserve_gb=existing['reserve_bytes']//GB,timezone=existing['timezone'])
                for item in fields:
                    if item['key'] in values:item['value']=values[item['key']]
                r['forms'][-1]['action']='reconfigure_server'
                fields.append(field('confirmed','Отключить прежние сопряжения и приглашения; сохранить все архивы. После перезапуска подключу клиентов заново.',False,'checkbox'))
            r['message']=self.issue or ('Выберите хранилище. Для режима резервных копий HA нужен уже существующий зашифрованный архив. Укажите резерв свободного места для SSD и бюджета. В этом режиме автоматическое удаление отключено.' if choices else 'Нет доступного раздела. Смонтируйте ext4 в /share либо сохраните первую зашифрованную копию на отдельном диске через HA и обновите состояние.')
            return
        s=c['server'];mode=s['network']['mode']
        r['actions'].append({'action':'settings','label':'Изменить параметры сервера'})
        r['message']=self.issue or f"Диск: {s['mount']}. Режим: {mode}. Бюджет: {s['budget_bytes']//GB} ГБ."
        if self.registry is None:
            r['message']+=' Перезапустите приложение, чтобы применить настройки.';return
        history=self.registry.history()
        for pair_id,entry in list(history.items())[-32:]:
            pair=entry['pair'];message='Отключён. История сохранена.' if entry['revoked'] else 'Ожидает подключения или передачи.'
            peer=self.runtime.peers.get(pair_id) if self.runtime else None
            if peer:
                message='На паузе.' if peer['journal'].get('paused') else 'Приём включён.'
                if peer['journal'].get('degraded'):message='Проверка диска не пройдена. Приём остановлен.'
                message+=progress_text(self.runtime.progress(pair_id))
            r['clients'].append(dict(id=pair_id,label=pair['label'],revoked=entry['revoked'],message=message,running=peer is not None))
        r['forms'].append(form('invite','Добавить клиент','Создать приглашение',[
            field('label','Название клиента'),field('quota_gb','Квота клиента, ГБ',250,'number'),
            field('max_gb','Максимальный размер одной копии, ГБ',1 if s.get('backend')=='location' else 32,'number'),
            field('keep_local','Профиль хранения',2,'profile',choices=[
                      dict(value=str(i),label=PROFILES[i]+f' · до {i+1} без удаления' if s.get('backend')=='location'
                           else PROFILES[i]+f' · локально {i} · на диске '+('3 / 4 / 3 / 4' if i==3 else '1 / 1 / 1 / 1'))
                      for i in (1,2,3)],
                  help='Сначала проверьте восстановление. Без подтверждения и ротации создание остановится по лимиту.' if s.get('backend')=='location' else 'На диске указаны последние / недельные / месячные / квартальные. Для экономного режима допускается удаление единственной локальной копии после подтверждения восстановления и свежей проверки HDD.')]))
        r['forms'].append(form('confirm','Ответ нового клиента','Подтвердить клиента',[field('code','Код ответа','','textarea')]))
        options=[dict(value=k,label=v['pair']['label']+' · '+str(v['pair']['max_backup_bytes']//GB)+' ГБ · '+k[-8:])
                 for k,v in history.items() if not v['revoked'] and self.runtime and k in self.runtime.peers]
        if options:
            r['forms'].append(form('raise_limit','Увеличить лимит размера копии','Сохранить и получить код',[
                field('pair_id','Клиент и текущий лимит',choices=options),
                field('max_gb','Новый максимум, ГБ','','number',min=1,
                      help='Не меньше текущего значения и не больше половины квоты. Укажите тот же размер для повторной выдачи кода.')] ))
        if s.get('backend')=='location':
            r['message']+=' Архивы доступны в резервных копиях HA. Контролируйте физический диск отдельно. Для ротации нужны проверка восстановления, согласие сервера и включение на клиенте.'
            for entry in r['clients']:
                store=self.stores.get(entry['id'])
                if store and store.receipts():
                    last=store.receipts()[-1]
                    entry['message']+=f" Проверено на хранилище HA · {last['slug']} · {last['date']} · {last['bytes']} байт."
            r['forms'].append(form('import_restore','Включить календарную ротацию для одного клиента','Подтвердить ротацию',[
                field('code','Подписанный код после реального восстановления','','textarea'),
                field('rotate','Я проверил отдельный диск и согласен удалять вышедшие из календаря архивы этого клиента после проверки. Копии HA вне Backup Guard сохраняются.',False,'checkbox')]))
            return
        r['forms'].append(form('import_restore','Подтвердить испытанное восстановление','Принять подтверждение',[field('code','Код из клиента после реального восстановления','','textarea')]))
        available=[]
        for pair_id,store in self.stores.items():
            try:records=store.receipts()
            except (OSError,ValueError,sqlite3.DatabaseError):
                for client in r['clients']:
                    if client['id']==pair_id:client['message']+=' Архив недоступен. Проверьте HDD; список копий не подтверждён.'
                continue
            for record in records:
                available.append((record['date'],dict(value='/'.join((pair_id,record['slug'],record['sha256'])),
                    label=(self.archive_labels.get(pair_id) or history[pair_id]['pair']['label'])+' · '+record['date']+' · '+record['slug'])))
        choices=[item for _,item in sorted(available,key=lambda item:item[0],reverse=True)[:100]]
        if choices:
            r['forms'].append(form('prepare_download','Скачать копию для восстановления','Проверить и подготовить скачивание',[
                field('archive','Архив (до 100 последних)',choices=choices)]))
            r['actions'].append({'action':'download_link','label':'Получить ссылку на подготовленный архив'})

    def _client_view(self,r,c):
        p=c['policy'];pair=c['pair'];e=c['enrollment']
        if e is not None:
            r['forms'].append(form('reset_client','Повторная настройка / новый ключ HA','Остановить прежнюю передачу и начать настройку',[
                field('confirmed','Все прежние архивы сохранить; старого клиента отключу на сервере. Новое сопряжение не получает разрешения на удаление.',False,'checkbox'),
                field('fresh','Подготовить новую первую копию (обязательно при смене ключа HA)',False,'checkbox'),
                field('recovery_saved','При создании новой копии: аварийный комплект нового ключа сохранён отдельно от HA',False,'checkbox')]))
        if self.view=='settings' or pair is None:
            r['forms'].append(form('configure_client','Расписание и ограничения','Сохранить настройки',[
                field('timezone','Часовой пояс',p['timezone']),field('hour','Час запуска',p['hour'],'number',min=0,max=23),
                field('minute','Минута запуска',p['minute'],'number',min=0,max=59),
                field('max_gb','Максимальный размер копии, ГБ',p['max_backup_bytes']//GB,'number'),
                field('reserve_gb','Свободный резерв на клиенте, ГБ',p['source_reserve_bytes']//GB,'number',help=space_hint('/backup')+'Проверьте размер последней копии в Настройки → Система → Резервные копии. Сумма максимума и резерва должна помещаться на диске.'),
                field('enable_creation','Автоматически создавать копии',p['enable_creation'],'checkbox'),
                field('enable_pruning','Ротация после проверки восстановления на обеих сторонах. Отключите накопление до 14 файлов перед включением.',p['enable_pruning'],'checkbox')]))
        if pair and self.view=='settings':
            r['forms'].append(form('hold_mode','Хранилище HA без удаления','Сохранить режим',[
                field('hold','Накапливать до 14 архивов на обеих сторонах',p['hold'],'checkbox',
                      help='Только Server RC6 или новее в режиме резервных копий HA. Остановка после 14 копий либо раньше при нехватке места. Не меняет квоту. Удаление должно быть выключено.')]))
            r['forms'].append(form('apply_limit','Увеличить лимит без нового сопряжения','Применить лимит',[
                field('code','Подписанный код увеличения от Server','','textarea'),
                field('max_gb','Подтвердите новый максимум, ГБ','','number',min=1)]))
        if e is None:
            r['forms'].insert(0,form('quick_start','Быстрый запуск','Подготовить первую копию',[
                field('timezone','Часовой пояс',p['timezone']),
                field('automatic','После подключения создавать ежедневно в 05:00',True,'checkbox'),
                field('recovery_saved','Аварийный комплект скачан и сохранён отдельно от HA',False,'checkbox',
                      help='Быстрый запуск сохраняет резерв места, отключает удаление и использует указанное время. Для другого расписания откройте расширенные настройки.')]))
            r['forms'].append(form('prepare','Первая копия','Подготовить первую копию',[
                field('recovery_saved','Я сохранил аварийный комплект текущих копий отдельно от HA',False,'checkbox')]))
            r['message']=self.issue or 'В настройках резервных копий HA включите шифрование, локальное хранение без автоматического удаления; штатное расписание — «Никогда». Состав: HA с базой, все приложения и SSL. Затем сохраните аварийный комплект.'
        elif e['instance_sha256'] is None:
            r['message']=self.issue or 'Ожидание первой копии и проверки завершения всех компонентов. Повторно создавать её не нужно.'
            if 'job_id' not in e['job']:
                r['actions'].append({'action':'reconcile_enrollment','label':'Найти завершённое задание первой копии'})
        elif pair is None:
            r['forms'].append(form('pair','Подключение к серверу','Принять приглашение',[
                field('code','Приглашение сервера (действует 15 минут)','','textarea')]))
            r['message']=self.issue or 'Первая копия подготовлена. Создайте приглашение на сервере и вставьте его сюда.'
            if self.suggestion:r['message']+=f' Рекомендованный лимит на Server с запасом 50% — {self.suggestion} ГБ.'
        else:
            if c['pair_response'] is not None:
                r['actions'].append({'action':'pair_response','label':'Повторно получить ответ для сервера'})
            peer=self.runtime.peers.get(pair['binding']['pair_id']) if self.runtime else None
            r['message']=self.issue or ('Клиент подключён к настройкам сервера. Перезапустите оба приложения.' if peer is None else 'Передача включена. Все удаления требуют отдельного подтверждения восстановления.')
            if peer:
                j=peer['journal'];owned=j.get('owned');pending=j.get('pending')
                r['message']=self.issue or ('На паузе.' if j.get('paused') else
                    f"Проверенных копий: {len(owned)}. "+({'create':'Создаётся копия.','snapshot':'Проверяется локальный архив.','transferring':'Копия передаётся на сервер.','received':'Архив проверен; завершается передача.'}[pending['phase']] if pending else 'Активного задания нет.'))
                incident=j.get('incident')
                if not self.issue and incident:
                    reason=incident.get('code')
                    if reason:r['message']=MESSAGES.get(reason,'Операция приостановлена. Проверьте уведомления Home Assistant и состояние сервера.')
                    if incident.get('overdue'):r['message']+=' Более 36 часов нет свежей проверенной копии.'
                r['message']+=progress_text(self.runtime.progress(pair['binding']['pair_id']))
                if not p['enable_pruning']:
                    slots=max(0,capacity(dict(p,keep_local=pair['keep_local']))-len(owned)-int(bool(pending)))
                    r['message']+=f' До остановки без удаления осталось заданий: {slots}.'
                if owned:
                    last=owned[-1]['record']
                    r['message']+=f" Последний архив · {last['slug']} · {last['date']} · {last['bytes']} байт."
                    if last['bytes']*5>=p['max_backup_bytes']*4:
                        r['message']+=' Архив занимает не менее 80% лимита. Увеличьте максимум на Server и перенесите код в «Изменить расписание».'
                    choices=[dict(value=i['record']['sha256'],label=i['record']['date']+' · '+i['record']['slug']) for i in owned]
                    r['forms'].append(form('accept_restore','Результат пробного восстановления','Записать подтверждение',[
                        field('sha256','Копия, восстановленная в отдельной тестовой системе',choices=choices),
                        field('restored','Я действительно восстановил и проверил эту копию, не только скачал или расшифровал',False,'checkbox')]))
                    r['actions'].append({'action':'export_restore','label':'Копировать подтверждение для сервера'})
                r['actions'] += [dict(action=x,label=y) for x,y in [('pause','Пауза'),('resume','Продолжить'),('create_now','Создать сейчас'),('recheck','Перепроверить HDD')]]
            r['actions'].append({'action':'settings','label':'Изменить расписание'})
        r['forms'].sort(key=lambda f:f['action']=='reset_client')

    def action(self,user,body):
        try:return self._action(user,body)
        except Exception as error:
            self.issue=public_error(error)
            raise

    def _action(self,user,body):
        with self.lock:
            name=body.get('action');c=self.config.get()
            require(not self.configuration_changed or name=='restart','restart_required')
            if name=='diagnose':
                exact(body,())
                return diagnose(c,self)
            if name in ('refresh','settings'):
                exact(body,());self.view='settings' if name=='settings' else 'main'
                if name=='refresh' and c['role']=='server':self._mounts()
                return {'message':'Состояние обновлено.'}
            if name=='create_now' and self.needs_restart:
                return {'message':'Сначала перезапустите приложение для применения настроек.'}
            if name=='restart':
                exact(body,())
                def restart():
                    self.restarting=True
                    try:self.local.http('POST','/addons/self/restart')
                    except Exception:self.restarting=False;self.suggestion=None;raise
                return self.enqueue(restart)
            if c['role']=='server':
                reply=self._server_action(user,name,body,c)
            else:
                reply=self._client_action(name,body,c)
            if name in ('hold_mode','apply_limit','raise_limit','confirm') or name=='configure_client' and c['pair']:
                self.needs_restart=True
            if name in ('pair','confirm','configure_server','invite'):
                self.issue=None
            return reply

    def _mounts(self):
        from .native_volume import discover_shares
        from .location_store import locations
        info=discover_shares()
        self.mounts=[m for m in info.get('mounts',[]) if type(m) is dict and m.get('type')=='disk'
                     and m.get('usage')=='share' and m.get('filesystem')=='ext4']
        for target,witness in locations(self.local).items():
            self.mounts.append(dict(name=target,usage='backup',uuid=witness))

    def _server_action(self,user,name,b,c):
        if name in ('configure_server','reconfigure_server'):
            fields=('mount','budget_gb','reserve_gb','timezone','mode','server_host','port','subnet','mtu','keepalive')
            exact(b,fields+(('confirmed',) if name=='reconfigure_server' else ()))
            require((c['server'] is None)==(name=='configure_server'),'invalid_configuration_transition')
            if name=='reconfigure_server':
                require(b['confirmed'] is True and b['mount']==c['server']['mount'],'invalid_configuration_transition')
            self._mounts()
            matches=[m for m in self.mounts if m['name']==b['mount']];require(len(matches)==1,'volume_unavailable')
            raw={k:b[k] for k in ('mode','server_host','port')}
            if raw['mode']=='wireguard':raw.update({k:b[k] for k in ('subnet','mtu','keepalive')})
            settings=dict(network=validate_network(raw,'server'),mount=b['mount'],uuid=matches[0]['uuid'],
                budget_bytes=number(b['budget_gb']),reserve_bytes=number(b['reserve_gb']),timezone=b['timezone'])
            if matches[0]['usage']=='backup':settings['backend']='location'
            validate_server(settings)
            from .native_volume import mount_selection,NativeVolume
            if settings.get('backend')=='location':
                from .location_store import Location
                Location(self.local,settings['mount'],settings['uuid'])
            else:
                with NativeVolume(mount_selection({'mounts':self.mounts},settings['mount'],settings['uuid']),settings['uuid']) as volume:volume.check()
            if name=='reconfigure_server':
                require(settings['uuid']==c['server']['uuid'],'volume_unavailable')
                if self.runtime:
                    for pair_id in self.runtime.peers:self.runtime.command(pair_id,'pause')
                self.registry.reset_connections(settings['budget_bytes'])
            self.config.update(server=settings)
            self.configuration_changed=True
            return {'message':'Сохранено. Перезапустите приложение. В HA укажите порт выбранного режима. В частной сети внешний проброс не нужен. Управление наружу не открывайте.'}
        require(self.registry is not None,'unconfigured')
        if name in ('pause','resume','recheck'):
            exact(b,('pair_id',));require(not self.registry.history()[b['pair_id']]['revoked'],'client_revoked')
            self.runtime.command(b['pair_id'],name)
            return {'message':'Команда принята. Повторная проверка не снимает блокировку до успешного чтения архивов.'}
        if name=='prepare_download':
            exact(b,('archive',));require(type(b['archive']) is str and len(b['archive'])<256,'invalid_archive')
            pair_id,slug,digest=b['archive'].split('/')
            store=self.stores[pair_id]
            found=[r for r in store.receipts() if r['slug']==slug and r['sha256']==digest]
            require(len(found)==1 and self.volume is not None,'unknown_archive')
            return self.enqueue(lambda:self.downloads.prepare(user,store,found[0],self.volume))
        if name=='download_link':
            exact(b,());return {'message':'Архив повторно проверен. Ссылка действует 15 минут только для текущего администратора.','url':self.downloads.link(user)}
        if name=='invite':
            exact(b,('label','quota_gb','max_gb','keep_local'))
            pair_id='pair-'+secrets.token_hex(16);j=self.open_journal(pair_id,'')
            network=c['server']['network'];address=None
            if network['mode']=='wireguard':
                used={p['pair']['client_address'] for p in self.registry.history().values() if not p['revoked']}
                used.update(read_invitation(v.encode(),now=json.loads(v)['body']['issued'])['client_address'] for v in self.registry.data['invitations'].values())
                address=next((str(a) for a in ipaddress.ip_network(network['subnet']).hosts()
                              if str(a)!=network['address'] and str(a) not in used),None)
                require(address is not None,'no_tunnel_address')
            raw=invitation(j.signer,self._identity(j.signer,network['mode']),network,pair_id=pair_id,
                receiver_id=c['id'],volume_uuid=c['server']['uuid'],label=b['label'],quota_bytes=number(b['quota_gb']),
                max_backup_bytes=number(b['max_gb']),keep_local=b['keep_local'],now=int(datetime.now(timezone.utc).timestamp()),client_address=address)
            self.registry.offer(raw)
            return {'message':'Передайте приглашение только администратору нужного клиента. Срок — 15 минут.','code':raw.decode()}
        if name=='confirm':
            exact(b,('code',));require(type(b['code']) is str,'invalid_code')
            self.registry.confirm(b['code'].strip().encode())
            return {'message':'Клиент зарегистрирован. Перезапустите Server и Client, чтобы начать передачу.'}
        if name=='raise_limit':
            from .limits import issue
            exact(b,('pair_id','max_gb'))
            pid=b['pair_id'];size=number(b['max_gb'])
            peer=self.runtime.peers.get(pid) if self.runtime else None
            require(peer is not None,'unknown_client')
            lock=peer['worker'].work_lock
            require(lock.acquire(blocking=False),'ha_busy')
            try:
                require(not peer['journal'].get('active'),'ha_busy')
                entry=self.registry.history().get(pid)
                require(entry and not entry['revoked'],'unknown_client')
                try:
                    code=issue(peer['journal'].signer,entry['pair'],size,int(datetime.now(timezone.utc).timestamp()))
                    self.registry.raise_maximum(pid,size)
                except ValueError:require(False,'invalid_limit')
            finally:lock.release()
            self.issue=None
            return {'message':'Скопируйте код и перезапустите Server. В течение 15 минут примените код в Client → Изменить расписание и перезапустите Client.','code':code}
        if name=='revoke':
            exact(b,('pair_id',));self.registry.revoke(b['pair_id'])
            if self.runtime and b['pair_id'] in self.runtime.peers:
                try:self.runtime.command(b['pair_id'],'pause')
                except Exception:self.stop.set();raise
            return {'message':'Приём от клиента остановлен. Архивы сохранены. Перезапустите сервер для удаления сетевого сопряжения.'}
        if name=='import_restore':
            if c['server'].get('backend')=='location':
                exact(b,('code','rotate'))
                require(b['rotate'] is True,'receiver_denied')
            else:exact(b,('code',))
            require(type(b['code']) is str and len(b['code'])<=16384,'invalid_code')
            raw=b['code'].encode();body=json.loads(raw);pair_id=body.get('body',{}).get('binding',{}).get('pair_id')
            require(self.runtime is not None and pair_id in self.runtime.peers,'unknown_client')
            peer=self.runtime.peers[pair_id]
            def accept():
                with peer['worker'].work_lock:
                    peer['approval'].install(raw,peer['store'].receipts(),lambda r:peer['store'].verify([r]))
            return self.enqueue(accept)
        raise ValueError('Unknown server action')

    def _client_action(self,name,b,c):
        if name=='hold_mode':
            exact(b,('hold',))
            require(c['pair'] and type(b['hold']) is bool and not c['policy']['enable_pruning']
                    and not self.busy and not self.journal.get('delete') and not self.journal.get('pending'),'ha_busy')
            policy=validate_policy(dict(c['policy'],hold=b['hold']))
            self.config.update(policy=policy)
            return {'message':'Режим сохранён. Перезапустите Client. Файлы останутся на месте.'}
        if name=='apply_limit':
            from .limits import apply
            exact(b,('code','max_gb'))
            require(c['pair'] is not None and not self.busy,'unpaired')
            try:pair=apply(c['pair'],b['code'],int(datetime.now(timezone.utc).timestamp()))
            except ValueError:require(False,'invalid_limit')
            size=number(b['max_gb'])
            require(size==pair['max_backup_bytes'] and size>=c['policy']['max_backup_bytes'],'invalid_limit')
            policy=validate_policy(dict(c['policy'],max_backup_bytes=size))
            self.config.update(pair=pair,policy=policy)
            self.view='main';self.issue=None
            return {'message':'Максимум сохранён. Если Server уже перезапущен, перезапустите только Client. Прежние архивы сохранены.'}
        if name=='reset_client':
            exact(b,('confirmed','fresh','recovery_saved'))
            require(b['confirmed'] is True and type(b['fresh']) is bool and type(b['recovery_saved']) is bool
                    and c['enrollment'] is not None and not self.busy,'invalid_configuration_transition')
            fresh=b['fresh'];e=c['enrollment']
            self.ha.info()
            if fresh:require(b['recovery_saved'] is True,'recovery_not_saved')
            else:
                require(e['instance_sha256'] is not None and e['job']['key_sha256']==hashlib.sha256(self.ha.config().encode()).hexdigest(),'encryption_key_changed')
                self.ha.find_job(e['job'],verify_job=False)
            if self.runtime and c['pair'] and c['pair']['binding']['pair_id'] in self.runtime.peers:
                self.runtime.command(c['pair']['binding']['pair_id'],'pause')
            replacement=initial('client')
            replacement['journal_id']='client-state-'+secrets.token_hex(16)
            replacement['policy']=dict(c['policy'],enable_creation=False,enable_pruning=False,hold=False)
            if not fresh:
                replacement.update(enrollment=e,recovery_sha256=c['recovery_sha256'],historical=c['historical'])
            self.config.update(**replacement);self.configuration_changed=True
            return {'message':'Прежние копии и журналы сохранены. Перезапустите Client. На сервере отключите прежнего клиента и выдайте новое приглашение. Проверку восстановления нужно подтвердить заново.'}
        if name=='reconcile_enrollment':
            exact(b,());e=c['enrollment']
            require(e is not None and e['instance_sha256'] is None and 'job_id' not in e['job'],'invalid_enrollment')
            def reconcile():
                job=self.ha.reconcile_enrollment(e['job'])
                self.config.update(enrollment=dict(job=job,instance_sha256=job['instance_sha256']))
            return self.enqueue(reconcile)
        if name=='pair_response':
            exact(b,());require(c['pair'] is not None and c['pair_response'] is not None,'unpaired')
            return {'message':'Это тот же ответ. Передайте его серверу до истечения приглашения; повторное подтверждение уже зарегистрированного клиента не требуется.','code':c['pair_response']}
        if name=='configure_client':
            exact(b,('timezone','hour','minute','max_gb','reserve_gb','enable_creation','enable_pruning'))
            p=dict(c['policy'],**{k:b[k] for k in ('timezone','hour','minute','enable_creation','enable_pruning')},
                   max_backup_bytes=number(b['max_gb']),source_reserve_bytes=number(b['reserve_gb']))
            validate_policy(p)
            if c['pair'] is not None:require(p['max_backup_bytes']<=c['pair']['max_backup_bytes'],'maximum_exceeds_server')
            self.config.update(policy=p);self.view='main';self.issue=None
            return {'message':'Настройки сохранены. Для уже работающего клиента перезапустите приложение.'}
        if name in ('prepare','quick_start'):
            quick=name=='quick_start'
            exact(b,('recovery_saved','timezone','automatic') if quick else ('recovery_saved',))
            require(b['recovery_saved'] is True and c['enrollment'] is None,'invalid_enrollment')
            policy=c['policy']
            if quick:
                policy=validate_policy(dict(policy,timezone=b['timezone'],hour=5,minute=0,enable_creation=b['automatic'],
                                            enable_pruning=False,hold=False))
            key=hashlib.sha256(self.ha.config().encode()).hexdigest();self.ha.info()
            free=shutil.disk_usage('/backup').free
            if quick:
                allowed=(free-policy['source_reserve_bytes'])//GB
                require(allowed>=1,'source_full')
                policy=validate_policy(dict(policy,max_backup_bytes=min(allowed*GB,policy['max_backup_bytes'])))
            require(free>=policy['max_backup_bytes']+policy['source_reserve_bytes'],'source_full')
            job=dict(name='Backup Guard '+secrets.token_hex(16),started=datetime.now(timezone.utc).isoformat(),
                     components=self.ha.expected_components(),key_sha256=key)
            require(not self.busy,'operation_busy')
            baseline=self.ha.historical_inventory()
            self.config.update(enrollment=dict(job=job,instance_sha256=None),recovery_sha256=key,historical=baseline,policy=policy)
            def create():
                job['job_id']=self.ha.create_exact_job(job['name'],key)
                self.config.update(enrollment=dict(job=job,instance_sha256=None))
            return self.enqueue(create)
        if name=='pair':
            exact(b,('code',));require(type(b['code']) is str and c['pair'] is None,'invalid_pair')
            e=c['enrollment'];require(e and e['instance_sha256'],'enrollment_incomplete')
            now=int(datetime.now(timezone.utc).timestamp());raw=b['code'].strip().encode();offer=read_invitation(raw,now=now)
            client=dict(self._identity(self.journal.signer,offer['network']['mode']),instance_sha256=e['instance_sha256'],epoch=self.journal.epoch)
            metadata=self.ha.find_job(e['job'],verify_job=False)
            require(metadata['bytes']<=min(offer['max_backup_bytes'],c['policy']['max_backup_bytes']),'actual_backup_too_large')
            reply,pair=accept_invitation(raw,self.journal.signer,client,now=now)
            policy=dict(c['policy'],keep_local=pair['keep_local'],max_backup_bytes=min(c['policy']['max_backup_bytes'],pair['max_backup_bytes']))
            self.config.update(pair=pair,policy=policy,pair_response=reply.decode())
            return {'message':'Перенесите ответ на сервер. После подтверждения перезапустите оба приложения.','code':reply.decode()}
        require(c['pair'] is not None and self.runtime is not None,'unpaired')
        pair_id=c['pair']['binding']['pair_id'];peer=self.runtime.peers[pair_id]
        if name in ('pause','resume','create_now','recheck'):
            exact(b,())
            if name=='create_now':
                from .policy import due
                if not due(datetime.now(timezone.utc).timestamp(),peer['journal'].get('day'),
                           c['policy'],manual=True):
                    return {'message':'Проверьте расписание. Создание выключено или сегодня уже была попытка.'}
                if peer['journal'].get('pending') or peer['journal'].get('paused'):
                    return {'message':'Есть незавершённое задание или включена пауза.'}
                try:peer['worker'].channel.current()
                except Exception:
                    return {'message':'Нет подтверждённой связи с Server. После запуска подождите 3–4 минуты и проверьте соединение.'}
            self.runtime.command(pair_id,name)
            return {'message':'Команда принята.'}
        if name=='accept_restore':
            exact(b,('sha256','restored'));require(b['restored'] is True,'restore_not_confirmed')
            records=[i['record'] for i in self.journal.get('owned')]
            found=[r for r in records if r['sha256']==b['sha256']];require(len(found)==1,'unknown_archive')
            raw=make_approval(self.journal.signer,c['pair']['binding'],found[0],hashlib.sha256(self.ha.config().encode()).hexdigest())
            return self.enqueue(lambda:peer['approval'].install(raw,records,peer['blobs'].check_original))
        if name=='export_restore':
            exact(b,());peer['approval'].load()
            return {'message':'Передайте подтверждение администратору сервера. Ключ восстановления в нём отсутствует.',
                    'code':read_regular(self.journal.root/'restore-approval.json',16384).decode()}
        raise ValueError('Unknown client action')
