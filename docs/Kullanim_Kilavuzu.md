# ForensicDD — Kullanım Kılavuzu ve Dokümantasyon

Bu belge, **ForensicDD** aracının kurulumunu, temel bileşenlerini ve adli bilişim standartlarına uygun şekilde uzak sistemlerden olay müdahalesi (incident response) işlemleri için nasıl kullanılacağını detaylandırmaktadır.

## İçindekiler
1. [Ön Gereksinimler](#ön-gereksinimler)
2. [Sisteme Bağlantı Kurma](#sisteme-bağlantı-kurma)
3. [Adli İmaj Alma Süreci](#adli-i̇maj-alma-süreci)
   - [Tam Disk İmajı](#tam-disk-i̇majı)
   - [RAM İmajı (Volatility Analizi İçin)](#ram-i̇majı-volatility-analizi-i̇çin)
4. [Hash Doğrulama (Integrity Check)](#hash-doğrulama-integrity-check)
5. [Log İzleme ve Raporlama](#log-i̇zleme-ve-raporlama)
6. [Sık Karşılaşılan Hatalar ve Çözümleri](#sık-karşılaşılan-hatalar-ve-çözümleri)

---

### 1. Ön Gereksinimler
ForensicDD bağımsız çalışan bir Python masaüstü uygulamasıdır. Uzaktaki (hedef) Linux veya Unix tabanlı sunucudan verileri güvenli şekilde yerel bilgisayarınıza kopyalar.

*   **Yerel Sistem (Sizin Bilgisayarınız):** Python 3.8+ yüklü olmalı ve kütüphaneler (`pip install -r requirements.txt` ile) kurulmuş olmalıdır.
*   **Hedef Sistem:** Hedef cihazda disk imajı alabilmek için `dd` ve (dosya boyutunu küçültmek istenirse) `gzip` gibi standart araçların bulunması yeterlidir. Hedef sunucudaki hesabınızın disklere okuma erişimi olacak yetkilere (*root* veya *sudo* hakkı) sahip olması önerilir. RAM analizi için hedefte [AVML](https://github.com/microsoft/avml) aracının uyumlu (indirilip çalıştırılabilir) olması gerekmektedir (uygulama AVML'yi otomatik aktarmaya çalışır).

---

### 2. Sisteme Bağlantı Kurma
`main.py` çalıştırıldıktan sonra açılan uygulamada ilk sekme **Bağlantı** sekmesidir.

1.  **Hedef IP Adresi:** Olay müdahalesi yapılacak sunucunun IP adresini girin `192.168.1.100`.
2.  **Kullanıcı Adı:** SSH ile bağlanılacak yetkili kullanıcı hesabı (Örn: `root` veya `ubuntu`).
3.  **Şifre / SSH Anahtarı:** Güvenli bağlantı için parolanızı veya `.pem` uzantılı gizli anahtarınızı gösterin.
4.  **Bağlan:** Butona tıkladığınızda hedef sistem ile güvenli köprü (SSH) kurulur. Sistem bilgileri ekranda gösterilir ve durum çubuğu `● Bağlandı` olarak güncellenir.

> **Uyarı:** Bağlantı koptuğunda veya sunucu kapandığında uygulama hata logu oluşturur, ağı kontrol ediniz.

---

### 3. Adli İmaj Alma Süreci
Bağlantı başarılı olduktan sonra **İmaj Alma** sekmesine geçiş yapabilirsiniz. İki temel mod bulunur: **Tam Disk İmajı** ve **RAM İmajı**.

#### Tam Disk İmajı
Birebir (bit-for-bit) kopya oluşturmak için kullanılır.

1.  **Diskleri Getir:** Butona basarak uzaktaki fiziksel/mantıksal sürücülerin listesini (örn. `/dev/sda`, `/dev/nvme0n1`) dropdown menüye yükleyin.
2.  **Hedef Seçimi:** İmajını almak istediğiniz diski menüden seçin. *İpucu: Sadece belirli uzantıları (Örn: `.log, .txt`) almak istiyorsanız Özel Hedef Uzantılar alanını doldurabilirsiniz (Geliştirme Aşamasında).*
3.  **Çıktı Yapılandırması:** 
    *   **Blok Boyutu:** Kopyalama hızını etkiler. Genellikle `4M` veya `1M` idealdir.
    *   **İmaj Formatı:** İşlenmemiş raw imaj (kriminolojik delil) için `.dd`, daha az yer kaplaması için Sıkıştırılmış `.dd.gz` seçin.
    *   **Çıktı Dosya Adı / Dizini:** İmajın kendi bilgisayarınıza ne adla ve nereye kaydedileceğini belirleyin.
4.  **Vaka Meta Verisi:** Bu alan isteğe bağlıdır ancak adli bilişim raporunda yer alacağı için *Vaka Numarası* ve *İnceleyen Kişi* bilgilerinin girilmesi profesyonellik açısından önerilir.
5.  **İmaj Almayı Başlat:** Süreci başlatır. Alt kısımdaki **İlerleme Çubuğu**, hız ve kalan süre (ETA) anlık olarak güncellenir.

#### RAM İmajı (Volatility Analizi İçin)
Açık süreçler, ağ bağlantıları veya zararlı yazılımların incelenmesi için `RAM` dökümü almak istediğinizde kullanılır.

1.  Uygulama üzerinden **RAM İmajı** modunu seçin.
2.  Çıktı Klasörünü ayarlayıp işlemi başlatın. 
3.  Program hedef sisteme (gerekirse otomatik indirme ile) AVML payload'ını yollar, RAM dump'ını geçici bir alana kaydeder ve ardından güvenli şekilde sizin bilgisayarınıza indirip hedeften izini temizler.

---

### 4. Hash Doğrulama (Integrity Check)
En önemli adli bilişim prensiplerinden biri alınan kopyanın (imajın) orijinalliğinin korunması ve bozulmamış olmasıdır. ForensicDD bunu **SHA-256** standardı ile doğrular.

1. İşlem tamamlandığında uygulama, uzak sunucudaki orijinal veri kaynağının Hash'ini hesaplar.
2. Eşzamanlı olarak kendi bilgisayarınıza inen imaj dosyasının da Hash'ini hesaplar.
3. Bu iki veri setini karşılaştırır. 
    * Değerler eşleşirse (MATCH): İmajın birebir aynı olduğu ve yolda herhangi bir verinin değişmediği **kriptografik olarak kanıtlanmıştır**.
    * Değerler eşleşmezse (FAILED): Bağlantı kopukluğu veya veri bozulması olduğunu gösterir (Gerekirse işlemi tekrar ediniz).
    
Sonuçlar hem ekranda gösterilir hem de rapora yazdırılarak işlemi garanti altına alır. İstendiği zaman manuel olarak **Hash Doğrula** sekmesinden daha eski dosyalarınız için kontrol yapabilirsiniz.

---

### 5. Log İzleme ve Raporlama

**Log İzleyici:**
İşlem sırasında uzak sunucu bağlantısı veya imaj hatalarını gerçek zamanlı görmek için **Log İzleyici** sekmesini kullanabilirsiniz. Uygulamanın her bir adımı (`forensic_session_YYYYMMDD_HHMM.log` formatında) burada depolanır.

**HTML Raporu:**
Bir imaj veya RAM kopyalama süreci bittiğinde, girilen tüm meta veriler, sistem bilgileri, doğrulanan Hash çıktıları ve tüm olay günlüğü profesyonel görünümde bir **HTML dosyası** olarak bulunduğunuz dizine kaydedilir. İşlem bitiminde "Raporu görüntülemek ister misiniz?" onayı çıktığında bu rapora hızlı bir şekilde erişip pdf olarak dışarı aktarabilirsiniz (Tarayıcı yardımıyla).

---

### 6. Sık Karşılaşılan Hatalar ve Çözümleri

*   **"SSH Bağlantısı Yok" (No SSH Connection):** İmaj sekmesindeyken bağlantının kopmasıdır. Bağlantı sekmesine geri dönüp bağlantıyı yenileyin.
*   **Yetki / İzin (Permission Denied) Hataları:** `/dev/sda` gibi ana disklere okuma işlemi yalnızca root hesabı veya `sudo` yetkisi ile yapılabilir. Parola ile giriş yaptıysanız yetkili bir kullanıcı değilseniz işlem başarısız olur.
*   **"Bağlantı Zaman Aşımına Uğradı" (Timeout):** Sunucunun port 22 (SSH) üzerinden erişime kapalı olduğunu veya VPN/Ağ kurallarının erişimi engellediğini gösterir.
*   **Hash Uyuşmazlığı (FAILED):** Nadiren görülen bu durum, transfer anında paketin (şifreli ağ katmanında) bozulması veya hedefte `dd` tamamlanamamasından dolayı eksik veri inmesidir. İnternet bağlantınızı kontrol edip kopyalamayı tekrar başlatın.

---
_Geliştirici Notu: ForensicDD; hızı, sağlamlığı (bütünlük) ve profesyonel HTML raporları ile modern olay müdahalesi (Incident Response) çözümleri arasında size kolaylık sağlamayı hedefler._
