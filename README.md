# 🛡️ SOC Monitor CLI

> Uma ferramenta de monitoramento de processos em tempo real focada em Blue Team, Análise Forense e Detecção de Anomalias com Machine Learning.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-success)

## 📋 Sobre o Projeto

O **SOC Monitor** é uma evolução do `htop` desenhada especificamente para profissionais de Cibersegurança. Diferente de monitores comuns, esta ferramenta agrega dados de múltiplas instâncias (threads), calcula hash de executáveis em tempo real e utiliza **Isolation Forest (Machine Learning)** para detectar comportamentos anômalos no consumo de recursos.

### ✨ Funcionalidades

- **📊 Monitoramento Agregado:** Soma o consumo de CPU/RAM de todas as threads/processos filhos de um alvo (ex: Chrome, Java).
- **🧠 Análise com IA:** Usa o algoritmo *Isolation Forest* para aprender o padrão do processo e alertar desvios.
- **🔐 Forense em Tempo Real:** Calcula o SHA256 do executável monitorado para validação de integridade.
- **🌐 Monitoramento de Rede:** Identifica conexões ativas, IPs públicos e portas suspeitas (potenciais backdoors).
- **🎨 Interface Rica:** Dashboard visual construído com a biblioteca `rich`.

## 🚀 Instalação

### Pré-requisitos

Certifique-se de ter o Python 3 e o gerenciador de pacotes `pip` instalados.

```bash
# Instalar dependências
pip install psutil scikit-learn rich
