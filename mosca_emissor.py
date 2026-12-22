#!/usr/bin/env python3
"""Mosca Emissor: cada programa de seguranca emite o evento REAL dele
para a Mosca SIEM, em 2 linhas, sem simulacao.

Uso dentro de qualquer programa:
    from mosca_emissor import Emissor
    emissor = Emissor("fecha-portas")            # 1 linha, uma vez
    emissor.emitir("porta perigosa aberta", ip="1.2.3.4")   # quando acontece

Grava 1 linha JSON por evento em eventos.jsonl, no formato que a
Mosca SIEM ja le ({"fonte", "mensagem", "ip"}), mais hora UTC, numero
de sequencia e cadeia de hash: se alguem apagar ou adulterar uma linha
no meio, verificar_cadeia() aponta onde quebrou.
Mosca de Seguranca sempre ativa.
"""
import hashlib, json, os, re
from datetime import datetime, timezone
from mosca_seguranca import MoscaSeguranca

MAX_MENSAGEM = 500
_FONTE_OK = re.compile(r"^[a-z0-9][a-z0-9\-_]{0,63}$")
_IP_OK = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$|^[a-zA-Z0-9\-]+$")


def _hash_evento(seq, fonte, mensagem, ip, hora, anterior):
    bruto = f"{seq}|{fonte}|{mensagem}|{ip}|{hora}|{anterior}"
    return hashlib.sha256(bruto.encode()).hexdigest()[:32]


class Emissor:
    def __init__(self, fonte, arquivo="eventos.jsonl"):
        fonte = str(fonte).strip().lower()
        if not _FONTE_OK.match(fonte):
            raise ValueError("fonte invalida: use letras minusculas, numeros e hifen")
        self.fonte = fonte
        self.arquivo = arquivo
        self.mosca = MoscaSeguranca()
        self._seq, self._anterior = self._retomar()

    def _retomar(self):
        """Continua a cadeia de onde o arquivo parou (nao recomeca do zero)."""
        if not os.path.exists(self.arquivo):
            return 0, "inicio"
        ultimo = None
        with open(self.arquivo, encoding="utf-8") as f:
            for linha in f:
                linha = linha.strip()
                if linha:
                    try:
                        ultimo = json.loads(linha)
                    except json.JSONDecodeError:
                        ultimo = None
        if ultimo and "seq" in ultimo and "hash" in ultimo:
            return int(ultimo["seq"]), str(ultimo["hash"])
        return 0, "inicio"

    def emitir(self, mensagem, ip="local"):
        mensagem = " ".join(str(mensagem).split())[:MAX_MENSAGEM]
        if not mensagem:
            raise ValueError("mensagem vazia nao vira evento")
        ip = str(ip).strip() or "local"
        if not _IP_OK.match(ip):
            raise ValueError("ip invalido")
        self.mosca.vigiar(self.fonte, "emitir evento")
        self._seq += 1
        hora = datetime.now(timezone.utc).isoformat(timespec="seconds")
        h = _hash_evento(self._seq, self.fonte, mensagem, ip, hora, self._anterior)
        evento = {"seq": self._seq, "hora_utc": hora, "fonte": self.fonte,
                  "mensagem": mensagem, "ip": ip,
                  "anterior": self._anterior, "hash": h}
        with open(self.arquivo, "a", encoding="utf-8") as f:
            f.write(json.dumps(evento, ensure_ascii=False) + "\n")
        self._anterior = h
        return evento


def ler_eventos(arquivo="eventos.jsonl"):
    """Le as linhas validas; linha quebrada e contada, nao escondida."""
    eventos, quebradas = [], 0
    if not os.path.exists(arquivo):
        return eventos, quebradas
    with open(arquivo, encoding="utf-8") as f:
        for linha in f:
            linha = linha.strip()
            if not linha:
                continue
            try:
                eventos.append(json.loads(linha))
            except json.JSONDecodeError:
                quebradas += 1
    return eventos, quebradas


def verificar_cadeia(arquivo="eventos.jsonl"):
    """True se nenhum evento foi apagado/adulterado; senao, onde quebrou."""
    eventos, quebradas = ler_eventos(arquivo)
    if quebradas:
        return {"integra": False, "motivo": f"{quebradas} linha(s) quebrada(s)",
                "eventos": len(eventos)}
    anterior, seq_esperado = "inicio", 1
    for ev in eventos:
        if ev.get("seq") != seq_esperado:
            return {"integra": False, "eventos": len(eventos),
                    "motivo": f"sequencia quebrou: esperado {seq_esperado}, veio {ev.get('seq')}"}
        if ev.get("anterior") != anterior:
            return {"integra": False, "eventos": len(eventos),
                    "motivo": f"elo quebrou no evento {ev.get('seq')}"}
        esperado = _hash_evento(ev["seq"], ev["fonte"], ev["mensagem"],
                                ev["ip"], ev["hora_utc"], ev["anterior"])
        if esperado != ev.get("hash"):
            return {"integra": False, "eventos": len(eventos),
                    "motivo": f"hash nao confere no evento {ev.get('seq')} (adulterado)"}
        anterior, seq_esperado = ev["hash"], seq_esperado + 1
    return {"integra": True, "eventos": len(eventos), "motivo": "cadeia inteira"}


if __name__ == "__main__":
    emissor = Emissor("exemplo")
    print(emissor.emitir("login falhou 5 vezes", ip="5.6.7.8"))
    print(emissor.emitir("porta perigosa aberta scan", ip="1.2.3.4"))
    print(verificar_cadeia())
    print("Arquivo: eventos.jsonl (a Mosca SIEM le com ingerir_linha)")
