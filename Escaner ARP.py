import scapy.all as scapy

scapy.ls(scapy.Ether) # Con ls vemos los campos totales del protocolo. En este caso es Ether.
print("------------------------------------------------------------------")

# Si modificamos un campo intencionalmente, también aparecerá modificado en ls

trama = scapy.Ether(dst="ff:ff:ff:ff:Ff:ff") # Por ejemplo modificamos la MAC de destino, la hacemos broadcast para que llegue a toda la red local.
scapy.ls(trama) # En el output veremos que ds ya tiene asignado la direcció nde arriba. 

print("------------------------------------------------------------------")

trama_arp = scapy.ARP(pdst = "192.168.1.0/24") # pdst es el campo IPfield. Enviaremos un ARP consultando todo un rango local, Scapy reconoce la cadena de texto con CIDR y por tanto no es necesario crear un bucle que escaneee una dirección tras otra.
# Recordar cambiar la dirección si es otro rango de red!!
# Teniendo ya loos valores mínimos necesarios procedemos a encapsular. Como es un paquete de capa dos no es necesario encapsular más allá. Ni siquiera usa paquete IP al ser un protocolo de red local.
# Para encapsular es de izquierda a derecha siguiendo el modelo TCP/IP 

armado = trama/trama_arp # Si tenemos alguna duda de los valores podemos usar nuevamente ls. 

scapy.ls(armado)

# Una cosa es que se ejecute y otra que muestre los resultados, aquí depende de que tipo de envío queremos hacer. Si es un envío de capa 2, capa 3 u otro. 
# Para la capa dos usamos la función srp arrojará dos tuplas, la primera tupla son dos listas 1. Lo enviado y lo recibido y 2. Lo que no tuvo respuesta. 
# COmo son dos salidas, hay que almacenarlas las dos.

respondidos , norespondidos = scapy.srp(armado , timeout = 1)  # Como se crearán dos "canales" uno de respondidos y otro de no respondidos (en el caso de srp) el canal de respondidos tendrá dos listas. 
# ¿Cuanto debería esperar Scapy si es que un destino no le responde a su solicitud? POr defecto infinito por eso se utiliza timeout = 1, para  que espere un segundo, el cual es un tiempo bastante prudente
# Considerando que la red es rapida.

# Los resultados todavía no se imprimen en la pantalla, pero están almacenados en la variable "respondidos" para sacarlos debemos extraer todos los elementos
# Una buena manera es con un bucle FOR:

for elementos in respondidos: # Se accede a cada uno de los elementos y se imprimen. 
    print(f"IP: {elementos[1].psrc} MAC: {elementos[1].hwsrc}") # Seleccionaremos el elemento número 1 que es la respuesta (la pregunta es el 0) Cada pregunta o respuesta en un paquete en sí mismo por lo tanto podemos acceder a sus campos y extraer los necesarios, por ejemplo psrc u otro.
    # La presentacion es importante, colocamos en una cadena de texto y usamos f. Extraemos la dirección de origen y la mac de origen que es la información que nos interesa
    # Si solo usamos print(elementos) tendrémos pregunta:respuesta que contine un montón de información innesesaria. 

