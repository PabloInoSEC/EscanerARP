import scapy.all as scapy
import argparse

# =========================== # argparse # ========================= #

parser = argparse.ArgumentParser(description="Escaneo ARP de red local. Hecho por Pablo Inostroza, propósito educativo.")
parser.add_argument("-ip" , "--i" , help = "Rango de dirección IP a escanear, debe ir con CIDR.")
args = parser.parse_args()

# ========================== # FUNCIONES # ========================= #

def armado_Ether(hardwareaddress): # Función para armar trama Ethernet. 
    trama_ether = scapy.Ether(dst=hardwareaddress) # Cambiamos la dirección de destino, la cual muchas veces es de difusión.
    return trama_ether 


def armado_ARP(A): # Función para armar una trama ARP. 
    trama_arp = scapy.ARP(pdst = A) # Si queremos que la IP solicitada sea un rango completo, podemos usar la notación CIDR correspondiente.
    return trama_arp

   
def encapsulado(ethernet, arp): # Armamos el paquete propiamente tal.
    paquete = ethernet/arp 
    return paquete

def envio_paquete(paquete2):
    respondidos , norespondidos = scapy.srp(paquete2, timeout = 1) # Recordemos que srp entrega una tupla con dos objetos, respondidos y no respondidos. En este caso dejamos no respondidos de lado ya que no nos interesa trabajar con ello.
    return respondidos

def parsing(respondidos): # Para acceder a los elementos de respondidos usamos un bucle
    for elementos in respondidos: # Cada elemento de respondido conssta de un paquete de solicitud y un paquete de respuesta, nosotros sólo queremos las respuestas, que son [1]
        print(f"IP: {elementos[1].psrc} MAC: {elementos[1].hwsrc}") # Como la respuesta es un efecto, un paquete


# ========================== ENTRADAS =====================================# 


# ========================== # LLAMADA A LAS FUNCIONES # ========================= #

paquete2 = encapsulado(armado_Ether("ff:ff:ff:ff:ff:ff") , armado_ARP(args.i)) #Solo llamadas y los valores.

respondidos = envio_paquete(paquete2)
final = parsing(respondidos)








