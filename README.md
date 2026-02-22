# ForensicDD — Uzak Adli İmaj Alma Aracı

ForensicDD, SSH üzerinden uzak Linux sunucularına bağlanarak diskin genel imajını veya RAM dökümünü alma işlemlerini güvenli ve bütünlüğü doğrulanmış (hash kontrolü) bir şekilde gerçekleştiren profesyonel ve modern görünümlü bir adli bilişim (digital forensics) aracıdır.

## 🚀 Özellikler

*   **Uzak Disk İmajı Alma**: Ağ üzerinden hedef diskin veya belirli bölümlerin bit-bit tam kopyasını alma.
*   **RAM İmajı Alma**: Uzak sistemin belleğinin uçucu (volatile) analiz için kopyalanması (AVML gibi araçlarla entegreli).
*   **Bütünlük Kontrolü (Hash Doğrulama)**: İmaj alma işlemi sonrası hem hedef cihazdaki verinin hem de alınıp yerelde kaydedilen imajın SHA-256 hash'lerini hesaplayarak verinin adli olarak değiştirilmediğini kanıtlar (Hash Match).
*   **Gelişmiş Raporlama**: İşlemler esnasında log kayıtları tutar ve adli bilişim standartlarına uygun şekilde detaylı, logların ve hash kontrolünün de barındığı görsel bir **HTML adli bilişim raporu** oluşturur.
*   **Modern Arayüz**: Python `customtkinter` kullanılarak tasarlanmış, akıcı, modern, kullanıcı dostu ve karanlık (dark) tema tabanlı arayüz.

## ⚙️ Kurulum

Projenin çalışması için bilgisayarınızda **Python 3.8+** (tercihen 3.10 veya üzeri) yüklü olmalıdır.

1. Proje dizinine terminalden gidin:
```bash
cd forensic_tool
```

2. Proje bağımlılıklarını kurun:
```bash
pip install -r requirements.txt
```

*(Not: Sanal ortam / virtual environment kullanmanız önerilir)*

## 🛠 Kullanım

Uygulamayı başlatmak için proje dizininde şu komutu çalıştırın:
```bash
python main.py
```

### Bağlantı ve İmaj Alma Süreci
1. **SSH Bağlantısı (Bağlantı Sekmesi):** Uygulama açıldığında hedef makinenin **IP Adresi**, **Kullanıcı Adı** ve **Şifresini** (veya SSH Anahtarını) yazıp "Bağlan" butonuna tıklayarak uzak sistemi doğruluğundan emin şekilde sisteme ekleyin.
2. **Ayarlar ve İmaj (İmaj Alma Sekmesi):** 
   - Araç "Diskleri Getir" ile karşıdaki fiziksel ve mantıksal aygıtları listeler.
   - İmaj alınacak birimi (Örn: `/dev/sda` veya RAM imajı) ve çıktının nereye yazılacağını ("Çıktı Dizini") seçin.
   - İsteğe bağlı olarak **Vaka Numarası** ve **İnceleyen Kişi** bilgilerini rapora yansıtılmak üzere doldurabilirsiniz.
   - **İmaj Almayı Başlat** butonu ile süreci başlatın.
3. **Doğrulama ve Rapor:** İşlem başarıyla bittiğinde, arka planda hash'ler otomatik karşılaştırılır ve size işlemin bütünlüğü bozulmadan tamamlandığını görebileceğiniz bir HTML Raporu oluşturulur. Açmak isteyip istemediğiniz sorulduğunda onay vererek raporunuzu inceleyebilirsiniz.

## 📄 Dosya Yapısı

*   `main.py`: Uygulamanın ana grafiksel (GUI) arayüzünü ve ana backend mantığını barındıran temel dosyadır.
*   `translate.py`: Arayüzde yer alan metinleri daha önceden kolayca İngilizce-Türkçe arası geçiş amaçlı kullanılan çeviri (translation) aracı.
*   `requirements.txt`: Python kütüphane bağımlılıkları.
*   `.gitignore`: Gereksiz log, imaj ve önbellek dosyalarının git takibinden çıkarılması için konulmuş kural dosyası.

## ⚖️ Yasal Uyarı / Lisans

Bu araç adli bilişim (forensics) eğitimleri ve yetkili olay müdahale (incident response) profesyonelleri kullanımı amacıyla geliştirilmiştir. Yalnızca **izinli (yetkili olduğunuz)** sistemlerde yasal sınırlar ve yönergeler çerçevesinde kullanılmalıdır. Aksi kullanımlardan geliştiriciler sorumlu tutulamaz.
