[Deutsch](README.de.md) · [English](README.md) · [Türkçe](README.tr.md)

# Spurenjäger

[![PyPI](https://img.shields.io/pypi/v/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![Python](https://img.shields.io/pypi/pyversions/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![Lisans](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](https://github.com/alikiratli/spurenjaeger/blob/main/LICENSE)

Linux için kimlik doğrulama günlüğü izleyicisi. `auth.log` dosyasını ya da
systemd journal'ı oturum açma etkinliği için izler, her denemenin kaynak IP
adresini çıkarır ve karşı taraf aynı katman-2 ağındaysa MAC adresini çekirdeğin
komşu tablosundan çözümler.

Debian ailesi sistemler (Kali, Debian, Ubuntu) için yazıldı; çekirdeğin
**üçüncü taraf bağımlılığı yok**, yalnızca Python standart kütüphanesi.

![Canlı oturum açma olaylarını gösteren GTK arayüzü; detay panelinde, MAC adresi
çözümlenmiş yerel alt ağdaki bir eşten gelen başarılı publickey girişi
açık](https://raw.githubusercontent.com/alikiratli/spurenjaeger/main/docs/screenshot-gui.png)

```
TIME                 EVENT                  USER      ORIGIN          MAC                SCOPE
2026-08-10 21:30:01  login_success          root      192.168.1.42    a4:83:e7:2b:19:c0  same subnet
2026-08-10 21:30:02  login_failure          admin     203.0.113.19    -                  routed
2026-08-10 21:30:03  privilege_escalation   kali      pts/0           -                  -
```

## Dürüstçe raporlananlar

MAC atfetmenin sert bir fiziksel sınırı var ve araç tahmin yürütmek yerine bu
sınıra uyuyor:

| Eşin konumu | MAC elde edilebilir mi | Spurenjäger ne diyor |
|---|---|---|
| Arayüzlerimizden biriyle aynı alt ağda | evet | ARP/NDP tablosundaki MAC |
| Yönlendirilmiş (internet, başka VLAN) | **hayır** | `routed — peer MAC is not observable from here` |
| Loopback | uygulanamaz | `connection originated on this host` |
| Kaynak IP yok (konsol, tty'de `sudo`) | uygulanamaz | `no network peer (local session)` |

Yönlendirilmiş bir bağlantının katman-2 başlığı her sekmede yeniden yazılır;
yerelde görülebilen tek MAC ağ geçidininkidir. Bunu "saldırganın MAC'i" diye
raporlamak yanlış olurdu, o yüzden asla yapılmıyor.

## Brute force tespiti

Olaylar kaynak bazında, kayan bir pencere üzerinde ilişkilendiriliyor. Üç şey
haber vermeye değer:

| Uyarı | Ne zaman tetiklenir |
|---|---|
| `brute_force` | tek kaynaktan pencere içinde yeterince başarısız deneme (varsayılan: 60 sn'de 5) |
| `user_enumeration` | tek kaynağın çok sayıda farklı hesabı denemesi (varsayılan: 4) |
| `success_after_failures` | aynı kaynaktan gelen başarısızlıkların hemen ardından bir girişin **başarılı olması** — günlük tarafından bakıldığında başarılı bir brute force tam olarak böyle görünür |

```
!! 2026-08-11 03:12:16  brute_force             203.0.113.19   5 failed attempts in 16s (root, admin, test, oracle) [routed, no MAC obtainable]
!! 2026-08-11 03:12:16  user_enumeration        203.0.113.19   4 different accounts tried in 16s (root, admin, test, oracle)
!! 2026-08-11 03:12:56  success_after_failures  192.168.1.42   kali logged in after 4 failed attempt(s) from this source within 9s [00:15:5d:ef:af:93]
```

Pencereler duvar saatine göre değil, her olayın kendi zaman damgasına göre
ölçülüyor; bu yüzden geçen ayın günlüğünü taramak, canlı çalışsaydı üreteceği
uyarıların tam olarak aynısını üretir. Aynı kaynak ve aynı tür için tekrar eden
uyarılar beş dakika bastırılıyor — bir saldırı bir uyarıdır, paket başına bir
tane değil. Ekran filtrelenmiş olsa bile tespit bütün olaylar üzerinde çalışır:
görünümü daraltmak, neyin saldırı sayıldığını değiştirmemeli.

`--threshold N` ve `--window SANIYE` ile ayarlanır, `--no-alerts` ile kapatılır.

## Kurulum

PyPI'den, herhangi bir dağıtımda:

```bash
pipx install spurenjaeger      # ya da: pip install --user spurenjaeger
```

Grafik arayüz ayrıca PyGObject istiyor; bu pip'ten değil dağıtımdan gelmeli —
Debian ailesinde `sudo apt install python3-gi gir1.2-gtk-3.0`.

Debian paketi olarak (Kali, Debian ve Ubuntu kullanıcılarının isteyeceği yol):

```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject \
                 python3-all python3-setuptools python3-pytest
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../spurenjaeger_0.2.0_all.deb
sudo apt install -f          # önerilen GTK paketlerini çeker
```

Ya da geliştirme için doğrudan kaynak ağacından:

```bash
pip install -e .
```

`/var/log/auth.log` dosyasını okumak `adm` grubuna üyelik gerektirir
(Debian/Ubuntu/Kali'de masaüstü kullanıcısı için varsayılan) ya da `sudo`.

## Kullanım

```bash
# diskte hâlihazırda olanı ayrıştır, rotasyona uğramış dosyalar dahil
spurenjaeger scan

# yalnızca başarısız denemeler, ayrıntılı
spurenjaeger scan -f -v

# canlı takip
spurenjaeger watch

# yalnızca MAC'i gerçekten çözümlenebilen eşler
spurenjaeger watch --local-only

# makine tarafından okunabilir çıktı
spurenjaeger scan --json

# ağ katmanının şu an gördüğü
spurenjaeger arp
```

İşe yarar bayraklar: `-l/--log <yol>`, `-j/--journal`, `-u/--user`, `--ip`,
`-n/--limit`, `--no-rotated`.

## Delil zinciri (chain of custody)

Bir bulgu, ancak custody kaydı kadar değerlidir. Vaka bir dizindir ve her
custody sahibi onun içine kendi akışını yazar: yalnızca ekleme yapılan,
hash-zincirli bir akış. Her kayıt bir öncekinin hash'ini taşır; bir kaydı
değiştirmek ya da silmek ondan sonraki bütün hash'leri bozar ve zinciri yalnızca
SHA-256 ve dosyalarla herkes yeniden türetebilir.

```bash
spurenjaeger ledger open 2026-014 -d "kışladan alınan dizüstü"
spurenjaeger ledger add /var/log/auth.log --id E1 -d "el konulan SSH günlüğü"
spurenjaeger ledger note "imajlar alındı, önce SSH günlüğü"

# ikinci bir bilirkişi, kendi makinesinde, kendi akışını yazıyor
spurenjaeger ledger join -d "bellek analizi"
spurenjaeger ledger note "dump'ta enjekte edilmiş kod yok"

spurenjaeger ledger show
spurenjaeger ledger check --evidence E1     # zincir tutmuyorsa çıkış kodu 3
```

```
cases/2026-014/
  ledger-ali@lab01.jsonl          kök: vakayı açtı, imajları aldı
  ledger-mehmet@lab02.jsonl       bellek analizi için katıldı
  ledger-ali@field-laptop.jsonl   olay yerinde alındı, sonradan kopyalandı
```

**Dosya başına tek yazar** işin özü: custody bir kişiye aittir ve iki
bilirkişinin aynı anda eklediği tek bir dosya, bozuk bir dosyadır. Yazara göre
bölmek bu disiplini umut edilen değil yapısal hale getirir; çevrimdışı alınan
bir akış da dizine kopyalanarak vakanın parçası olur.

**Katılmak neden önemli.** Bir vakaya katılan akış, ebeveyninin o andaki baş
(head) hash'ini kaydeder. Ebeveyn artık o noktadan öncesini yeniden yazamaz,
çünkü çocuk — ebeveynin kontrol etmediği bir dosya — çözümlenemez hale gelir.
Katılan ikinci bir custody sahibi, fiilen birincinin zincirini imzalamış olur:

```
$ spurenjaeger ledger check
case 2026-014: FAILED - mehmet@lab02 does not link up: its parent ali@lab01
has no record with that head - the parent's history was rewritten, or this
stream belongs to another case
  ali@lab01 (root): 2 record(s), head 700870c08e913721
  mehmet@lab02 (from ali@lab01): 2 record(s), head 05f7a6ef5326e36a, LINK BROKEN
```

Yukarıdaki yeniden yazılmış dosya *kendi başına* kusursuz doğrulanıyor. Onu
yakalayan şey kardeş akış.

`check` her akışı, aralarındaki bağları ve — `--evidence` ile — kayıtlı bir
dosyanın hash'ini kayıt anında alınan digest'e karşı yeniden hesaplar. Bunlardan
biri bile tutmazsa çıkış kodu sıfırdan farklı olur; yani komut bir betiğin
önüne kapı olarak konabilir. Vaka dizini `--case`, `$SPURENJAEGER_CASE` ya da
`./spurenjaeger-case` üzerinden gelir.

Vaka başı — bütün akışları kapsayan, okuma sırasından bağımsız tek bir digest —
`show` ve `check` tarafından basılır. Rapora yazılacak ya da ikinci bir custody
sahibine verilecek değer budur: makinenin dışında kayda geçmiş tek bir satır,
kurcalama tespiti ile kurcalamaya karşı korumanın arasında kalan boşluğu kapatan
şeydir.

### Bir taramayı kayda geçirmek

`scan --case` ile sıradan bir çalıştırma da arkasında custody kaydı bırakır:
günlük hash ile kaydedilir, ayrıştırılan her olay digest ile kayda geçer ve her
uyarı, dayandığı olaylara bağlı bir bulgu olarak yazılır.

```bash
spurenjaeger scan -l /mnt/evidence/auth.log --case cases/2026-021 \
    --evidence-id E1 --description "olay yerinde imajlandı 2026-08-27"
...
3 alert(s):
  !! 21:00:30  success_after_failures  203.0.113.19  root logged in after 8 failed attempt(s)

recorded 9 event(s) and 3 finding(s) as E1 in stream ali@lab01, case head 8ecf22a9
```

Kayda geçirme isteğe bağlı. Bir şeye bakmak için çalıştırılan tarama muayene
değildir; custody kaydını boş bakışlarla doldurmak onu daha değerli değil, daha
değersiz yapar. Ekran filtreleri (`-u`, `--ip`, `-n`) neyin kaydedildiğini asla
daraltmaz — neyin ilişkilendirildiğini asla daraltmadıklarıyla aynı sebeple.

Çivilenemeyen bir kaynak — siz okurken içeriği değişen canlı journal — anlamsız
bir digest verilmek yerine açıkça *unpinned* olarak kaydedilir. Ondan türeyen
her şey yine de olay digest'leriyle bağlıdır.

## Grafik arayüz

```bash
sudo apt install python3-gi gir1.2-gtk-3.0    # dağıtım paketleri, PyPI değil
spurenjaeger-gui                              # ya da: spurenjaeger-gui -l /var/log/auth.log -s
```

Ciddiyete göre renklendirilmiş canlı olay tablosu; başarısız denemeler ve MAC'i
gerçekten çözümlenebilen eşler için filtreler; atıf gerekçesini ve ham günlük
satırını gösteren bir detay paneli; ekranda ne varsa onun JSON dışa aktarımı.

İzleyici kendi thread'inde çalışır ve GTK'ya hiç dokunmaz: olaylar pencereye,
ana döngüde sınırlı gruplar hâlinde boşaltılan bir kuyruk üzerinden ulaşır —
yani günlük trafiğindeki bir patlama arayüzü dondurmaz. Yukarı kaydırıp bir şey
okurken otomatik kaydırma duraklar.

## Gerçek saldırı olmadan geliştirme

Bir üretici gerçekçi günlük trafiği oluşturur; böylece canlı mod, gerçek oturum
açma denemeleri kışkırtmadan denenebilir:

```bash
python tools/make_sample_log.py /tmp/sample-auth.log --count 200 --live
spurenjaeger watch -l /tmp/sample-auth.log -v      # ikinci bir terminalde
```

Testler:

```bash
pip install -e ".[dev]"
pytest                      # PyGObject ya da ekran yoksa GTK testleri atlanır
xvfb-run -a pytest          # onları da kapsar
```

## Yerleşim

```
spurenjaeger/
  models.py          AuthEvent, EventType, NetworkScope
  parsers/
    syslog.py        satır çerçeveleme + zaman damgası (BSD ve ISO biçimleri)
    rules.py         servis başına regex kuralları (sshd, sudo, su, login)
  sources/
    logfile.py       rotasyon/kesilme kurtarmalı tail -F, .gz arşivleri
    journal.py       journalctl --output=json akışı
  network/
    arp.py           /proc/net/arp ve `ip neigh`
    interfaces.py    bağlı alt ağlar — MAC'in var olup olmadığına karar verir
    resolver.py      kapsam sınıflandırması, önbellek, ARP sondalama
  monitor.py         kaynak → ayrıştırıcı → zenginleştirme hattı
  detect.py          kayan pencerede brute force uyarılarına ilişkilendirme
  evidence/
    event.py         kaynak-bağımsız Event — her forensik girdi için tek biçim
    ledger.py        bir custody sahibinin yalnızca-ekleme, hash-zincirli akışı
    case.py          vakaya bağlanmış, çapraz bağlı ve doğrulanabilir akışlar
    canonical.py     hash'i yetkili olan tek serileştirme
    adapters.py      AuthEvent / Alert → Event
  filters.py         her iki arayüzün paylaştığı filtre yüklemi
  cli.py             komut satırı arayüzü
  gui/
    window.py        ana pencere, thread sınırı, hata gösterimi
    eventtable.py    filtrelenmiş, otomatik kayan olay listesi
    details.py       seçili olay, atıf gerekçesi, ham satır
    app.py           Gtk.Application ve seçenekleri
data/
  spurenjaeger.desktop   Kali/GNOME/XFCE için menü girdisi
debian/                  Debian paketleme (dh + pybuild), man sayfaları
```

Başka bir servisi desteklemek, `parsers/rules.py` içine bir `Rule` eklemek
demek; başka hiçbir şey değişmiyor.

## Durum

Çekirdek, komut satırı, GTK3 arayüzü, brute force tespiti, custody defteri ve
hem Debian hem Arch paketlemesi çalışıyor; 182 test tarafından kapsanıyor.
Debian paketi lintian-temiz; Arch paketi `makepkg` altında namcap hatası
olmadan derleniyor.

Changelog `unstable` hedefliyor, Debian ve Kali'nin beklediği bu. Lintian bir
*Ubuntu* makinesinde çalıştırıldığında bunun için
`bad-distribution-in-changes-file` uyarısı veriyor; bu etiket, paketleme kusuru
değil, çalıştırıldığı dağıtımın yan ürünü.

Kali araç başvurusuna doğru sıradaki adım:
[bugs.kali.org](https://bugs.kali.org) üzerinde aracı, bağımlılıklarını,
mevcutlardan farkını anlatan ve bu depoyu gösteren bir talep açmak.

Aracın auth günlüklerinin ötesinde nereye gittiği — nötr bir olay şeması, hacim
problemi için triyaj, kaynaklar arası saat kayması düzeltmesi —
[docs/roadmap.md](docs/roadmap.md) içinde yazılı (İngilizce).

## Lisans

GPL-3.0-or-later. Bkz. [LICENSE](LICENSE).
