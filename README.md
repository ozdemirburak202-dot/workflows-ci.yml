# workflows-ci.yml
CI
# dns-tunneling-beacon-hunter

DNS sorgu loglarında yüksek entropili alt alan adlarını ve düzenli periyodik istekleri puanlayan CLI aracı. Odak: **Command and Control** davranış göstergelerinin tespiti.

## Kurulum ve Çalıştırma
```bash
pip install -r requirements.txt
python hunter.py --input samples/sample_data.json --config config/rules.json
pytest -v


