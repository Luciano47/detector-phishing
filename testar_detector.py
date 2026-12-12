#!/usr/bin/env python3
"""Teste de prova do detector de phishing."""
from detector_phishing import analisar

CASOS = [
    # (descricao, url, texto, nivel_minimo_esperado)
    ("site legitimo https", "https://www.google.com/search", "", "BAIXO"),
    ("github legitimo", "https://github.com/Luciano47", "", "BAIXO"),
    ("marca em subdominio falso", "https://google.login-seguro.xyz/entrar", "", "ALTO"),
    ("IP no lugar do dominio", "http://198.51.100.7/login", "", "ALTO"),
    ("truque do @", "https://google.com@198.51.100.7/", "", "CRITICO"),
    ("punycode", "https://xn--gogle-2ya.com/", "", "MEDIO"),
    ("encurtador", "https://bit.ly/3exemplo", "", "MEDIO"),
    ("sem https", "http://exemplo.com/pagina", "", "BAIXO"),
    ("texto de urgencia+senha", "", "URGENTE: sua conta sera bloqueada, digite sua senha", "ALTO"),
    ("texto de premio", "", "Voce ganhou um premio! Resgate agora", "MEDIO"),
    ("texto normal", "", "Reuniao amanha as 10h na sala 2", "BAIXO"),
    ("golpe completo url+texto", "http://correios.entrega-rapida.top/rastreio",
     "Ultima chance: atualize seus dados e informe o codigo", "CRITICO"),
]
ORDEM = {"BAIXO": 0, "MEDIO": 1, "ALTO": 2, "CRITICO": 3}

def main():
    ok = 0
    for desc, url, texto, minimo in CASOS:
        r = analisar(url, texto)
        passou = ORDEM[r["nivel"]] >= ORDEM[minimo] if minimo != "BAIXO" else r["nivel"] == "BAIXO"
        print(f"{'OK ' if passou else 'FALHOU'} {desc}: {r['nivel']} ({r['pontos']}/100) esperado>={minimo}")
        ok += passou
    # motivos sempre explicados quando ha risco
    r = analisar("http://198.51.100.7/login")
    extra = len(r["motivos"]) >= 2
    print(f"{'OK ' if extra else 'FALHOU'} motivos explicados: {r['motivos']}")
    ok += extra
    # pontuacao nunca passa de 100
    r = analisar("http://google.com@198.51.100.7:8080/" + "a" * 200,
                 "urgente digite sua senha voce ganhou premio")
    extra = r["pontos"] <= 100
    print(f"{'OK ' if extra else 'FALHOU'} teto de 100 pontos: {r['pontos']}")
    ok += extra
    total = len(CASOS) + 2
    print(f"\n{ok}/{total} verificacoes aprovadas")
    return 0 if ok == total else 1

if __name__ == "__main__":
    raise SystemExit(main())
