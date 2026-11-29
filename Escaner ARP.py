import scapy.all as scapy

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

# ========================== # LLAMADA A LAS FUNCIONES # ========================= #

ethernet = armado_Ether("ff:ff:ff:ff:ff:ff") #Solo llamadas y los valores.
arp = armado_ARP("192.168.1.0/24")
paquete2 = encapsulado(ethernet , arp)
respondidos =envio_paquete(paquete2)
final = parsing(respondidos)








