import scapy.all as scapy
import argparse

# =========================== # argparse # ========================= #

parser = argparse.ArgumentParser(description="Escaneo ARP de red local. Hecho por Pablo Inostroza, propósito educativo.") # Parser es una variable de clase ArgumentParser, del módulo argparse. Se crea el objeto para acceder a los atributos de la clase.
parser.add_argument("-ip" , "--i" , help = "Rango de dirección IP a escanear, debe ir con CIDR.") # add argument es un atributo del objeto de la clase ArgumentParser, con este podemos crear opciones como -ip, además viene la opción help
args = parser.parse_args() # COn este atributo se lee la entra de lusuario y la almacena en args.

validacion_entrada = ["0","1","2","3","4","5","6","7","8","9",".","/"]

for caracter in args.i: 
    if caracter not in validacion_entrada:
        print ("Caracter invalidao")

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
    for elementos in respondidos: # Cada elemento de respondido conssta de un paquete de solicitud y un paquete de respuesta, nosotros sólo queremos las respuestas, que es [1]
        print(f"IP: {elementos[1].psrc} MAC: {elementos[1].hwsrc}") # Como la respuesta es un efecto, un paquete



# ========================== # LLAMADA A LAS FUNCIONES # ========================= #

paquete2 = encapsulado(armado_Ether("ff:ff:ff:ff:ff:ff") , armado_ARP(args.i)) # Se deberán obtener los valorse de las funciones llamadas armado_Ether y armado_ARP para que sean valores de la función encapsulado, este valor (que es el return respondido) se almacena en paquete2

resultado = parsing(envio_paquete(paquete2)) # Dentro de la función se imprime lo necesario








