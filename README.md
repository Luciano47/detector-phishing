# Detector de Phishing

Analisa uma URL e/ou o texto de uma mensagem e pontua o risco de golpe
de **0 a 100** (BAIXO, MEDIO, ALTO, CRITICO), explicando cada motivo.
Sem internet e sem dependencias: so heuristicas explicaveis em Python.

Sinais verificados: falta de HTTPS, IP no lugar do dominio, truque do `@`,
punycode (`xn--`), link encurtado, excesso de subdominios/hifens, terminacao
suspeita, nome de marca fora do dominio principal (imitacao), URL longa,
caracteres codificados, porta incomum e, no texto, pressa/ameaca de bloqueio,
pedido de senha/codigo/cartao e promessa de premio.

> Heuristica de estudo: risco BAIXO nao garante que um link e seguro.
> Confira sempre o remetente e o dominio de verdade antes de clicar.

## Como rodar (Linux, Python 3)

```bash
python3 detector_phishing.py "http://correios.entrega-rapida.top/rastreio"
python3 detector_phishing.py "https://github.com/Luciano47"
python3 detector_phishing.py --texto "URGENTE: digite sua senha"
```

## Teste de prova

```bash
python3 testar_detector.py
```

14 verificacoes: sites legitimos ficam BAIXO; imitacao de marca, IP,
truque do `@`, punycode, encurtador e golpe completo (URL + texto)
sobem para MEDIO/ALTO/CRITICO, sempre com os motivos explicados.

## Aberto para estudantes e universidades

Este projeto e aberto para estudantes e universidades: use em aulas,
trabalhos e pesquisas sob a licenca MIT. Issues e pull requests sao
bem-vindos.

## Licenca

MIT — veja o arquivo `LICENSE`.
