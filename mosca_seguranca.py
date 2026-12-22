"""Mosca de Seguranca da Mosca Emissor.
Obscura, silenciosa, tipo fantasma/mosca na parede: ve tudo, nao se mostra.
Agil na anomalia: bloqueio imediato + alerta silencioso codificado.
Defensivo/educacional.
"""
import base64, hashlib, time

class MoscaSeguranca:
    def __init__(self):
        self._registro = []          # silencioso, codificado
        self._bloqueados = set()
        self._tentativas = {}

    def _anotar(self, evento):
        bruto = f"{time.time()}|{evento}".encode()
        self._registro.append(base64.b64encode(bruto).decode())

    def vigiar(self, origem, acao):
        """Retorna None se normal (invisivel). Bloqueia na anomalia."""
        a = str(acao).lower()
        anomalias = ["apagar eventos", "adulterar", "forjar", "senha", "golpe",
                     "invasao", "exploit", "banco exposto", "sem permissao"]
        if origem in self._bloqueados:
            self._anotar(f"bloqueado tentou de novo: {origem}")
            return "BLOQUEIO IMEDIATO"
        if any(x in a for x in anomalias):
            self._tentativas[origem] = self._tentativas.get(origem, 0) + 1
            self._anotar(f"anomalia: {origem} {acao}")
            if self._tentativas[origem] >= 2 or "golpe" in a or "invasao" in a:
                self._bloqueados.add(origem)
            return "BLOQUEIO IMEDIATO"
        return None  # mosca invisivel, tudo normal

    def integridade(self, dados):
        return hashlib.sha256(str(dados).encode()).hexdigest()

if __name__ == "__main__":
    m = MoscaSeguranca()
    print(m.vigiar("emissor", "emitir evento normal"))   # None, invisivel
    print(m.vigiar("estranho", "adulterar eventos"))
