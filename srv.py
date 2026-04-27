# Autores: Bruna Saturnino de Carvalho, Gabriell Laurentino

import socket
import struct
import sys
import random

MSG_HEL = 1
MSG_TRY = 2
MSG_RES = 3
MSG_BYE = 4
MSG_ERR = 5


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


def build_res(seqnum, pattern):
    """Constrói mensagem RES com payload de 8 bytes contendo o padrão ASCII."""
    payload = bytearray(8)
    for i, c in enumerate(pattern[:8]):
        payload[i] = ord(c)
    for i in range(len(pattern), 8):
        payload[i] = ord(' ')
    return build_message(MSG_RES, seqnum, payload)


def evaluate_guess(password, guess):
    """Avalia um palpite contra a senha. Retorna string com *, + ou -."""
    result = []
    for i in range(len(password)):
        if guess[i] == password[i]:
            result.append('*')
        elif guess[i] in password:
            result.append('+')
        else:
            result.append('-')
    return ''.join(result)


def main():
    if len(sys.argv) != 4:
        sys.exit(1)

    port = int(sys.argv[1])
    password_arg = sys.argv[2]
    nt = int(sys.argv[3])

    # Valida comprimento e caracteres da senha
    if not (4 <= len(password_arg) <= 8):
        sys.exit(1)
    if not all(c.isdigit() for c in password_arg):
        sys.exit(1)

    # Sequência de zeros indica geração aleatória
    if all(c == '0' for c in password_arg):
        na = len(password_arg)
        digits = list('0123456789')
        random.shuffle(digits)
        password = ''.join(digits[:na])
    else:
        # Verifica ausência de algarismos repetidos
        if len(set(password_arg)) != len(password_arg):
            sys.exit(1)
        password = password_arg

    na = len(password)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('0.0.0.0', port))

    clients_done = 0
    # Mapeamento endereço -> estado do cliente
    states = {}

    while clients_done < 2:
        data, addr = sock.recvfrom(1024)

        parsed = parse_message(data)
        if parsed is None:
            # Mensagem corrompida (checksum falhou), ignora
            continue

        msg_type, seqnum, payload = parsed

        if addr not in states:
            # Novo endereço: só aceita HEL com SEQNUM=0
            if msg_type == MSG_HEL and seqnum == 0:
                response = build_res(nt, '?' * na)
                states[addr] = {
                    'hel_res':  response,   # resposta ao HEL (para retransmissões)
                    'last_res': response,   # última resposta enviada
                    'next_exp': 1,          # próximo SEQNUM de TRY esperado
                    'last_try': 0,          # SEQNUM do último TRY recebido
                    'done':     False,
                }
                sock.sendto(response, addr)
            continue

        st = states[addr]

        # Cliente já encerrou: só reenviar resposta ao BYE duplicado
        if st['done']:
            if msg_type == MSG_BYE:
                sock.sendto(st['last_res'], addr)
            continue

        if msg_type == MSG_HEL:
            # HEL duplicado: reenviar resposta inicial
            sock.sendto(st['hel_res'], addr)

        elif msg_type == MSG_TRY:
            exp = st['next_exp']

            if seqnum == exp:
                st['last_try'] = seqnum

                if seqnum > nt:
                    # Excedeu número máximo de tentativas
                    res = build_message(MSG_ERR, 0)
                    st['last_res'] = res
                    sock.sendto(res, addr)
                else:
                    # Lê NA bytes do payload como valores inteiros
                    gb = list(payload[:na])
                    valid = all(0 <= b <= 9 for b in gb) and len(set(gb)) == na
                    if not valid:
                        # Palpite inválido (dígitos repetidos ou fora do range)
                        res = build_message(MSG_ERR, seqnum)
                        st['last_res'] = res
                        sock.sendto(res, addr)
                    else:
                        guess = ''.join(str(b) for b in gb)
                        st['next_exp'] += 1
                        feedback = evaluate_guess(password, guess)
                        remaining = nt - seqnum
                        res = build_res(remaining, feedback)
                        st['last_res'] = res
                        sock.sendto(res, addr)

            elif seqnum < exp:
                # TRY duplicado: reenviar última resposta
                sock.sendto(st['last_res'], addr)
            else:
                # SEQNUM fora de ordem: erro de protocolo
                res = build_message(MSG_ERR, 0)
                st['last_res'] = res
                sock.sendto(res, addr)

        elif msg_type == MSG_BYE:
            if seqnum == st['last_try']:
                # BYE válido: responde com a senha real e SEQNUM = -1 (0xFFFF)
                res = build_res(0xFFFF, password)
                st['last_res'] = res
                st['done'] = True
                sock.sendto(res, addr)
                clients_done += 1
            else:
                # SEQNUM inesperado: reenviar última resposta (pode ser duplicata)
                sock.sendto(st['last_res'], addr)

        else:
            # Tipo de mensagem inesperado
            res = build_message(MSG_ERR, 0)
            sock.sendto(res, addr)

    sock.close()


if __name__ == '__main__':
    main()
