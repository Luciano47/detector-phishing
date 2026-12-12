#!/usr/bin/env python3
"""Detector de phishing: analisa URL e/ou texto e pontua o risco (0-100).

Sem internet e sem dependencias: so heuristicas explicaveis, para estudo.
Nao substitui antivirus nem a verificacao do remetente de verdade.
"""
import argparse
import ipaddress
import re
import sys
from urllib.parse import urlparse, unquote

MARCAS = ["google", "microsoft", "apple", "amazon", "paypal", "netflix",
          "facebook", "instagram", "whatsapp", "banco", "bradesco",
          "itau", "santander", "caixa", "correios", "receita"]
ENCURTADORES = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly"}
TLDS_SUSPEITOS = {".zip", ".mov", ".xyz", ".top", ".click", ".work", ".gq", ".tk", ".ml", ".cf"}
PALAVRAS_URGENCIA = ["urgente", "imediatamente", "ultima chance", "última chance",
                     "conta sera bloqueada", "conta será bloqueada", "expire", "expira hoje"]
PALAVRAS_CREDENCIAL = ["digite sua senha", "confirme sua senha", "informe o codigo",
                       "informe o código", "dados do cartao", "dados do cartão",
                       "atualize seus dados", "valide sua conta"]
PALAVRAS_PREMIO = ["voce ganhou", "você ganhou", "premio", "prêmio", "sorteio", "resgate agora"]


def _nivel(pontos):
    if pontos >= 70:
        return "CRITICO"
    if pontos >= 45:
        return "ALTO"
    if pontos >= 20:
        return "MEDIO"
    return "BAIXO"


def analisar_url(url):
    """Retorna (pontos, motivos)."""
    motivos, pontos = [], 0
    bruto = (url or "").strip()
    if not bruto:
        return 0, ["URL vazia"]
    alvo = bruto if "://" in bruto else "http://" + bruto
    p = urlparse(alvo)
    host = (p.hostname or "").lower()
    caminho = unquote(p.path or "").lower()

    if p.scheme != "https":
        pontos += 15; motivos.append("sem HTTPS (conexao nao criptografada)")
    try:
        ipaddress.ip_address(host)
        pontos += 30; motivos.append("endereco e um IP, nao um nome de dominio")
    except ValueError:
        pass
    if "@" in bruto.split("://", 1)[-1].split("/", 1)[0]:
        pontos += 40; motivos.append("tem '@' antes do dominio (truque para esconder o destino real)")
    if "xn--" in host:
        pontos += 25; motivos.append("dominio em punycode (xn--), pode imitar letras de outra marca")
    if host in ENCURTADORES:
        pontos += 20; motivos.append("link encurtado: o destino real fica escondido")
    rotulos = [r for r in host.split(".") if r]
    if len(rotulos) >= 5:
        pontos += 15; motivos.append(f"muitos subdominios ({len(rotulos) - 2})")
    if host.count("-") >= 3:
        pontos += 10; motivos.append("muitos hifens no dominio")
    if any(host.endswith(t) for t in TLDS_SUSPEITOS):
        pontos += 15; motivos.append("terminacao de dominio muito usada em golpes")
    dominio_principal = ".".join(rotulos[-2:]) if len(rotulos) >= 2 else host
    for marca in MARCAS:
        if marca in host and marca not in dominio_principal:
            pontos += 35
            motivos.append(f"nome '{marca}' aparece fora do dominio principal (imitacao)")
            break
        if marca in caminho and marca not in dominio_principal:
            pontos += 20
            motivos.append(f"nome '{marca}' no caminho, mas o dominio e outro")
            break
    if len(bruto) > 120:
        pontos += 10; motivos.append("URL muito longa")
    if re.search(r"%(25|2e|2f|5c)", bruto, re.I):
        pontos += 10; motivos.append("caracteres codificados para esconder o destino")
    if p.port and p.port not in (80, 443):
        pontos += 10; motivos.append(f"porta incomum ({p.port})")
    return min(pontos, 100), motivos


def analisar_texto(texto):
    motivos, pontos = [], 0
    t = (texto or "").lower()
    for grupo, palavras, peso, rotulo in [
        ("urgencia", PALAVRAS_URGENCIA, 20, "pressa/ameaca de bloqueio"),
        ("credencial", PALAVRAS_CREDENCIAL, 30, "pede senha/codigo/dados do cartao"),
        ("premio", PALAVRAS_PREMIO, 20, "promessa de premio/sorteio"),
    ]:
        achadas = [w for w in palavras if w in t]
        if achadas:
            pontos += peso
            motivos.append(f"{rotulo}: '{achadas[0]}'")
    return min(pontos, 100), motivos


def analisar(url="", texto=""):
    pu, mu = analisar_url(url) if url else (0, [])
    pt, mt = analisar_texto(texto) if texto else (0, [])
    pontos = min(100, pu + pt)
    return {"pontos": pontos, "nivel": _nivel(pontos), "motivos": mu + mt,
            "pontos_url": pu, "pontos_texto": pt}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Detector de phishing (URL e/ou texto)")
    ap.add_argument("url", nargs="?", default="", help="URL para analisar")
    ap.add_argument("--texto", default="", help="texto da mensagem/e-mail")
    a = ap.parse_args(argv)
    if not a.url and not a.texto:
        ap.error("informe uma URL e/ou --texto")
    r = analisar(a.url, a.texto)
    print(f"Risco: {r['nivel']} ({r['pontos']}/100)")
    for m in r["motivos"]:
        print(f" - {m}")
    if not r["motivos"]:
        print(" - nenhum sinal conhecido encontrado (isso nao garante que e seguro)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
