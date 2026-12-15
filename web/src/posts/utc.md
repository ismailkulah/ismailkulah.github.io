---
tr: "Bir olay, iki saat dilimi"
en: "One event, two time zones"
tag: UTC
date: "2026-12-15"
---
<div lang="tr">

Bir günlük dosyasında saat 12.00, diğerinde 15.00 görünüyor. İlk kayıt UTC, ikincisi UTC+03.00 ise iki satır aynı ana ait olabilir. Önce her kaydın özgün saatini ve saat dilimini saklayın. Karşılaştırma için ikinci bir UTC sütunu ekleyin.

## Saniye mi, milisaniye mi?

Unix zamanı genellikle saniye olarak verilir. JavaScript ise milisaniye bekler. Aşağıdaki örnekte sonuç 1 Ocak 2024, saat 00.00 UTC olur.

</div>
<div lang="en">

One log reads noon, another reads 15:00. If the first uses UTC and the second UTC+03:00, they may refer to the same instant. Keep each original timestamp and its offset. Add a UTC column for comparison.

## Seconds or milliseconds?

Unix timestamps often count seconds. JavaScript expects milliseconds. This example returns midnight UTC on January 1, 2024.

</div>

```js
new Date(1704067200 * 1000).toISOString()
```
