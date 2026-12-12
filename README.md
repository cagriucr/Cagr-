# Oran Tahmin · Alt Panel Sistemi

Ana yönetici → alt paneller → (alt panelin alt panelleri) → üyeler.
Birine alt panel verdiğinizde o kişi kendi davet linkiyle üye toplar; ana yönetici tüm ağacı görür,
alt panel sahibi yalnızca kendisinin ve kendi alt panellerinin üyelerini görür.

## Çalıştırma
Node.js 22+ gerekir, ek paket yok.

```bash
ADMIN_USER=admin ADMIN_PASS=guclu-bir-sifre node server.js
# http://localhost:3000
```
İlk açılışta ana yönetici oluşturulur (ADMIN_PASS verilmezse rastgele şifre konsola yazılır).
Veriler `data/panel.db` (SQLite) dosyasındadır — yedekleyin.

## Özellikler
- **Alt paneller:** kullanıcı adı/şifre, komisyondan pay %, aktif/pasif, kendi alt panelini açma yetkisi.
- **Üyeler:** manuel ekleme veya davet linki (`/kayit?ref=KOD`) ile ön kayıt (18+ ve KVKK onayı zorunlu).
  Onay durumunu yalnızca ana yönetici değiştirir. CSV dışa aktarma.
- **Haftalık rapor:** bayiportal'dan alınan haftalık oynanan tutarlar `iddaa_üye_no;tutar` biçiminde yapıştırılır,
  her panelin oynanan / komisyon (%4, ayarlanabilir) / hakediş tutarı hesaplanır.

Not: bayiportal.iddaa.com ile otomatik bağlantı yoktur (resmi bir API bulunmuyor); eşleştirme iddaa üye numarası üzerinden yapılır.
