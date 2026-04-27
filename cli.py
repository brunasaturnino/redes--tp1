# Autores: Bruna Saturnino de Carvalho, Gabriell Laurentino

import socket
import struct
import sys

MSG_HEL = 1
MSG_TRY = 2
MSG_RES = 3
MSG_BYE = 4
MSG_ERR = 5

TIMEOUT = 1.0        # Temporização em segundos (stop-and-wait)
MAX_RETRANSMIT = 2   # Máximo de retransmissões por mensagem


def build_message(msg_type, seqnum, payload=None):
    """Constrói uma mensagem do protocolo com checksum (XOR dos demais bytes)."""
    seqnum = seqnum & 0xFFFF
    if payload is not None:
        raw = struct.pack('!BBH', msg_type, 0, seqnum) + bytes(payload)
    else:
        raw = struct.pack('!BBH', msg_type, 0, seqnum)
    cs = 0
    for i, b in enumerate(raw):
        if i != 1:
            cs ^= b
    result = bytearray(raw)
    result[1] = cs & 0xFF
    return bytes(result)


def parse_message(data):
    """Analisa e valida uma mensagem. Retorna (tipo, seqnum, payload) ou None se inválida."""
    if len(data) < 4:
        return None
    msg_type, checksum, seqnum = struct.unpack('!BBH', data[:4])
    payload = data[4:]
    cs = 0
    for i, b in enumerate(data):
        if i != 1:
            cs ^= b
    if (cs & 0xFF) != checksum:
        return None
    return (msg_type, seqnum, payload)


def send_recv(sock, server_addr, msg):
    """
    Envia msg e aguarda resposta válida (stop-and-wait com retransmissão).
    Retorna (tipo, seqnum, payload) da primeira resposta com checksum válido.
    Se esgotar MAX_RETRANSMIT tentativas sem resposta, imprime 'NO RES' e encerra.
    """
    retries = 0
    sock.sendto(msg, server_addr)
    while True:
        sock.settimeout(TIMEOUT)
        try:
            data, _ = sock.recvfrom(1024)
            parsed = parse_message(data)
            if parsed is not None:
                return parsed
            # Pacote corrompido: aguarda novo pacote sem retransmitir
        except socket.timeout:
            retries += 1
            if retries > MAX_RETRANSMIT:
                print("NO RES")
                sys.exit(1)
            sock.sendto(msg, server_addr)


def main():
    if len(sys.argv) != 3:
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])
    server = (host, port)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # Passo 1: enviar HEL e receber configuração inicial do jogo
    hel = build_message(MSG_HEL, 0)
    msg_type, nt, payload = send_recv(sock, server, hel)

    if msg_type != MSG_RES:
        sys.exit(1)

    # Determina NA contando os '?' no payload da resposta ao HEL
    na = sum(1 for b in payload if b == ord('?'))
    print("NA=%d, NT=%d" % (na, nt))

    seq = 0    # SEQNUM da tentativa atual (incrementa a cada slot válido)
    last = 0   # SEQNUM do último TRY enviado (usado no BYE)

    # Passo 2: loop de tentativas
    while seq < nt:
        line = sys.stdin.readline()
        if not line:
            # EOF: encerra loop para enviar BYE
            break

        line = line.strip()
        if not line:
            continue

        seq += 1
        last = seq

        # Monta payload do TRY: valores inteiros (0-9) por posição
        pb = bytearray(8)
        for i, c in enumerate(line[:8]):
            try:
                pb[i] = int(c)
            except ValueError:
                pb[i] = 255  # valor inválido: servidor responderá com ERR

        try_msg = build_message(MSG_TRY, seq, pb)
        msg_type, res_seq, res_payload = send_recv(sock, server, try_msg)

        if msg_type == MSG_RES:
            # Extrai os NA primeiros bytes do payload como caracteres ASCII
            pattern = ''.join(chr(b) for b in res_payload[:na])
            print("%d(%d) %s" % (seq, res_seq, pattern))
        elif msg_type == MSG_ERR:
            if res_seq > 0:
                # Palpite inválido (dígitos repetidos etc.): jogador pode tentar novamente
                print("RETRY %d" % res_seq)
                seq -= 1  # não consome esta tentativa
            else:
                # Erro de protocolo
                print("ERRO")
                sys.exit(1)

    # Passo 3: enviar BYE e imprimir a senha real
    bye = build_message(MSG_BYE, last)
    msg_type, _, payload = send_recv(sock, server, bye)

    if msg_type == MSG_RES:
        pwd = ''.join(chr(b) for b in payload[:na])
        print("Senha=%s" % pwd)

    sock.close()


if __name__ == '__main__':
    main()
