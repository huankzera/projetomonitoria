import psutil
import time
import hashlib
import os
import sys
from datetime import datetime
from collections import deque

# Tenta importar as bibliotecas externas, avisa se faltar
try:
    from sklearn.ensemble import IsolationForest
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.live import Live
    from rich.layout import Layout
    from rich.console import Group
    from rich.text import Text
except ImportError as e:
    print(f"Erro: Faltam bibliotecas. Instale com: pip install psutil scikit-learn rich")
    sys.exit(1)

# ================= CONFIGURAÇÕES SOC ================= #

CPU_ALERT = 80.0
MEM_ALERT_GB = 1.0
MAX_INSTANCES = 15
MAX_CONNECTIONS = 30
HISTORY_SIZE = 50  # Aumentado para dar mais contexto ao ML

# Portas comumente usadas por Backdoors/RATs
SUSPICIOUS_PORTS = {4444, 1337, 6666, 9001, 9050, 8080, 8888}

# ================= INICIALIZAÇÃO ================= #

console = Console()

# Históricos para análise de tendência e ML
history_data = {
    'cpu': deque(maxlen=HISTORY_SIZE),
    'mem': deque(maxlen=HISTORY_SIZE),
    'proc': deque(maxlen=HISTORY_SIZE),
    'conn': deque(maxlen=HISTORY_SIZE)
}

hash_cache = {}

# Modelo de Detecção de Anomalias
ml_model = IsolationForest(
    n_estimators=100,
    contamination=0.1,  # 10% de chance de ser anomalia
    random_state=42,
    n_jobs=-1 # Usa todos os cores para treinar
)
ml_trained = False

# ================= UTILITÁRIOS ================= #

def format_bytes(size):
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} PB"

def calcular_sha256(path):
    """Calcula hash apenas se não estiver em cache ou se o arquivo mudou."""
    if not path or not os.path.exists(path):
        return "N/A (Caminho inacessível)"

    if path in hash_cache:
        return hash_cache[path]

    try:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            # Lê em chunks para não estourar memória com arquivos grandes
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        digest = sha256.hexdigest()
        hash_cache[path] = digest
        return digest
    except (PermissionError, OSError):
        return "N/A (Acesso Negado)"

def is_ip_public(ip):
    """Verifica se um IP é roteável na internet (potencial C2)."""
    if ip in ["127.0.0.1", "0.0.0.0", "::1"]:
        return False
    return not (
        ip.startswith("10.") or
        ip.startswith("192.168.") or
        (ip.startswith("172.") and 16 <= int(ip.split('.')[1]) <= 31)
    )

# ================= LÓGICA CORE ================= #

def analisar_conexoes(pids):
    total_conns = 0
    suspicious_ports_found = set()
    public_ips_found = set()

    for pid in pids:
        try:
            proc = psutil.Process(pid)
            # Tenta pegar conexões IPv4 e IPv6
            for conn in proc.net_connections(kind="inet"):
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    total_conns += 1
                    ip, port = conn.raddr
                    
                    if port in SUSPICIOUS_PORTS:
                        suspicious_ports_found.add(port)
                    
                    if is_ip_public(ip):
                        public_ips_found.add(f"{ip}:{port}")
                        
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return total_conns, suspicious_ports_found, public_ips_found

def coletar_dados(nome_alvo):
    total_cpu = 0.0
    total_mem = 0
    pids = []
    exe_path = None

    # Otimização: Filtra antes de processar atributos pesados
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if proc.info['name'] and nome_alvo.lower() in proc.info['name'].lower():
                pids.append(proc.info['pid'])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    
    # Se não achou nada, retorna zerado
    if not pids:
        return 0, 0, [], None, 0, set(), set()

    # Segunda passada apenas nos PIDs filtrados (mais rápido)
    for pid in pids:
        try:
            p = psutil.Process(pid)
            total_cpu += p.cpu_percent()
            total_mem += p.memory_info().rss
            
            # Tenta pegar o exe do primeiro processo que permitir
            if not exe_path:
                try:
                    exe_path = p.exe()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
        except:
            pass

    total_conns, bad_ports, public_ips = analisar_conexoes(pids)

    return total_cpu, total_mem, pids, exe_path, total_conns, bad_ports, public_ips

def detectar_anomalia_ml(cpu, mem_gb, instancias, conns):
    global ml_trained
    
    # Adiciona ao histórico
    history_data['cpu'].append(cpu)
    history_data['mem'].append(mem_gb)
    history_data['proc'].append(instancias)
    history_data['conn'].append(conns)

    # Só treina se tiver histórico suficiente
    if len(history_data['cpu']) == HISTORY_SIZE:
        dataset = list(zip(
            history_data['cpu'], 
            history_data['mem'], 
            history_data['proc'], 
            history_data['conn']
        ))
        try:
            ml_model.fit(dataset)
            ml_trained = True
        except Exception:
            pass # Ignora erro de fit se os dados forem todos iguais (ex: tudo zero)

    # Predição
    if ml_trained:
        # Prevê baseada nos dados atuais
        features = [[cpu, mem_gb, instancias, conns]]
        prediction = ml_model.predict(features)
        return prediction[0] == -1 # -1 significa anomalia

    return False

# ================= DASHBOARD VISUAL ================= #

def gerar_layout(nome, cpu, mem, instancias, conns, sha256, ml_alert, alertas):
    
    # 1. A Tabela Principal
    tabela = Table(expand=True, title=f"🔍 SOC Monitor: [bold yellow]{nome}[/]")
    tabela.add_column("Métrica", style="cyan", justify="right")
    tabela.add_column("Valor Atual", style="white")

    tabela.add_row("🕒 Timestamp", datetime.now().strftime("%H:%M:%S"))
    
    cpu_style = "red bold" if cpu > CPU_ALERT else "green"
    tabela.add_row("🧠 CPU (Agregada)", f"[{cpu_style}]{cpu:.1f}%[/]")
    
    mem_gb = mem / (1024**3)
    mem_style = "red bold" if mem_gb > MEM_ALERT_GB else "green"
    tabela.add_row("💾 Memória RAM", f"[{mem_style}]{format_bytes(mem)}[/]")
    
    tabela.add_row("🧬 Instâncias/Threads", str(instancias))
    tabela.add_row("🌐 Conexões Ativas", str(conns))
    
    hash_display = f"{sha256[:15]}..." if sha256 and "N/A" not in sha256 else sha256
    tabela.add_row("🔐 Hash (SHA256)", hash_display)
    
    ml_status = "[bold red]ANOMALIA DETECTADA[/]" if ml_alert else "[green]Comportamento Normal[/]"
    tabela.add_row("🤖 Análise ML", ml_status)

    # 2. O Painel de Alertas
    painel_conteudo = ""
    painel_cor = "green"
    painel_titulo = "✅ SISTEMA ESTÁVEL"

    if alertas:
        painel_cor = "red"
        painel_titulo = "🚨 ALERTAS DE SEGURANÇA"
        painel_conteudo = "\n".join([f"• {a}" for a in alertas])
    else:
        painel_conteudo = "Nenhum indicador de compromisso (IoC) detectado no momento."

    painel_alerta = Panel(
        Text(painel_conteudo, style="bold white"),
        title=f"[{painel_cor}]{painel_titulo}[/]",
        border_style=painel_cor
    )

    # Retorna o grupo (Tabela + Painel juntos)
    return Group(tabela, painel_alerta)

# ================= LOOP PRINCIPAL ================= #

def iniciar_monitoramento(nome_alvo):
    console.clear()
    console.print(f"[bold green]▶ Iniciando engine de análise para:[/] {nome_alvo}")
    console.print("[dim]Calibrando sensores e inicializando ML...[/]\n")

    # Inicializa medição de CPU do psutil
    for p in psutil.process_iter():
        try: p.cpu_percent()
        except: pass
    
    # Loop visual
    with Live(console=console, refresh_per_second=1) as live:
        try:
            while True:
                # 1. Coleta
                cpu, mem, pids, exe, conns, bad_ports, public_ips = coletar_dados(nome_alvo)
                mem_gb = mem / (1024**3)
                
                # 2. Análise (Hashing e ML)
                sha256 = calcular_sha256(exe) if exe else "Processo não encontrado"
                ml_is_anomaly = detectar_anomalia_ml(cpu, mem_gb, len(pids), conns)

                # 3. Definição de Alertas
                alertas = []
                if not pids:
                    alertas.append("Processo não está em execução.")
                else:
                    if cpu >= CPU_ALERT: alertas.append(f"Pico de CPU ({cpu:.1f}%)")
                    if mem_gb >= MEM_ALERT_GB: alertas.append(f"Alto consumo de memória ({format_bytes(mem)})")
                    if len(pids) >= MAX_INSTANCES: alertas.append(f"Muitas instâncias filhas ({len(pids)})")
                    if conns >= MAX_CONNECTIONS: alertas.append(f"Tráfego de rede intenso ({conns} conns)")
                    if bad_ports: alertas.append(f"Porta não padrão detectada: {bad_ports}")
                    if public_ips: 
                        # Mostra apenas os primeiros 2 IPs para não poluir
                        ips_list = list(public_ips)[:2]
                        alertas.append(f"Conexão Externa Suspeita: {ips_list}")
                    if ml_is_anomaly: alertas.append("IA detectou desvio de padrão comportamental")

                # 4. Renderização
                renderable = gerar_layout(nome_alvo, cpu, mem, len(pids), conns, sha256, ml_is_anomaly, alertas)
                live.update(renderable)

                time.sleep(2)

        except KeyboardInterrupt:
            console.print("\n[bold yellow]⚠ Monitoramento interrompido pelo usuário.[/]")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        alvo = sys.argv[1]
    else:
        alvo = input("Digite o nome do processo para monitorar (ex: chrome, python): ").strip()
    
    if alvo:
        iniciar_monitoramento(alvo)