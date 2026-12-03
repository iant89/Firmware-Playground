| Operation | Image | Backend | Seconds | MiB/s |
| --- | --- | --- | ---: | ---: |
| hash (md5+sha1+sha256+histogram) | mixed | python | 1.314 | 194.8 |
| hash (md5+sha1+sha256+histogram) | mixed | native | 1.288 | 198.8 |
| hash (md5+sha1+sha256+histogram) | random | python | 1.152 | 222.2 |
| hash (md5+sha1+sha256+histogram) | random | native | 1.176 | 217.8 |
| hash (md5+sha1+sha256+histogram) | erased | python | 1.638 | 156.3 |
| hash (md5+sha1+sha256+histogram) | erased | native | 1.633 | 156.7 |
| entropy (4 KiB windows) | mixed | python | 1.595 | 160.5 |
| entropy (4 KiB windows) | mixed | native | 1.664 | 153.9 |
| entropy (4 KiB windows) | random | python | 1.323 | 193.4 |
| entropy (4 KiB windows) | random | native | 1.377 | 185.9 |
| entropy (4 KiB windows) | erased | python | 2.291 | 111.8 |
| entropy (4 KiB windows) | erased | native | 2.247 | 113.9 |
| signature scan | mixed | python | 0.23 | 1114.7 |
| signature scan | mixed | native | 0.025 | 10383.8 |
| signature scan | random | python | 4.583 | 55.9 |
| signature scan | random | native | 0.161 | 1585.9 |
| signature scan | erased | python | 0.926 | 276.6 |
| signature scan | erased | native | 0.084 | 3052.3 |
| strings (extract + classify) | mixed | python | 25.121 | 10.2 |
| strings (extract + classify) | mixed | native | 5.091 | 50.3 |
| strings (extract + classify) | random | python | 30.469 | 8.4 |
| strings (extract + classify) | random | native | 5.657 | 45.3 |
| strings (extract + classify) | erased | python | 16.585 | 15.4 |
| strings (extract + classify) | erased | native | 0.566 | 452.4 |
| binary diff (CDC) | mixed | python | 16.91 | 30.3 |
| binary diff (CDC) | mixed | native | 2.103 | 243.5 |
