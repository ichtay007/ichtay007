# Caso 1: Phishing y Exfiltración por DNS

* **Entorno:** TryHackMe SOC Simulator
* **Herramientas:** Splunk, IRP Portal, Analyst VM
* **Resultado:** Verdadero Positivo (Escalado a Nivel 2)

---


### ¿Qué pasó?
Un usuario recibió un correo de phishing con un archivo `.zip` adjunto. Al abrirlo, se ejecutó un script de PowerShell que abrió una conexión remota (*Reverse Shell*) hacia el atacante. Desde ahí, el atacante revisó carpetas compartidas internas y sacó archivos usando consultas DNS (`nslookup`).

---
### Pasos que seguí en Splunk

**1. Asignarme la alerta y revisar el correo y el equipo afectado**,
Busqué el remitente y el archivo adjunto en los logs para confirmar si el usuario lo había recibido y abierto:
```spl
index=* "john@hatmakereurope.xyz" OR "ImportantInvoice-Febrary.zip"
```
* **Lo que encontré:** El correo llegó al usuario `michael.ascot` en el equipo `win-3450` y el archivo fue ejecutado.

<img width="959" height="301" alt="Captura de pantalla 2026-12-02 192200" src="https://github.com/user-attachments/assets/140d74e0-91c4-4864-85ca-503cf013da62" />

<img width="937" height="212" alt="image" src="https://github.com/user-attachments/assets/0439d09e-1c61-44b1-9856-53e8740bc742" />

---


**2. Rastrear la ejecución de PowerShell**
Filtré los eventos de creación de procesos en el equipo afectado para ver qué hizo el archivo al abrirse:
```spl
index=* host.name="win-3450" event.code=1 process.name="*powershell.exe"
```
* **Lo que encontré:** El archivo lanzó PowerShell usando *PowerCat* para conectarseal subdominio 2.tcp.ngrok.io en el puerto 19282.

<img width="1007" height="279" alt="image" src="https://github.com/user-attachments/assets/2c44a0b3-c2c0-4a5b-9975-c892a18c4c7d" />


---

**3. Confirmar el robo de datos EXfiltracion por DNS**
Revisé qué comandos corrió el atacante después de entrar y noté mucho tráfico DNS raro:
```spl
index=* host.name="win-3450" process.name="*nslookup.exe"
```
* **Lo que encontré:** Desde la carpeta `C:\Users\michael.ascot\downloads\exfiltration\`, PowerShell ejecutó `nslookup.exe` repetidamente enviando fragmentos de archivos comprimidos codificados en Base64 hacia el dominio `haz4rdw4re[.]io`

<img width="961" height="583" alt="image" src="https://github.com/user-attachments/assets/c9b5c12a-d558-4d5f-b9f7-621fd8d35c7e" />
<img width="697" height="236" alt="image" src="https://github.com/user-attachments/assets/48f825c9-c596-4000-bc01-0c30a9d37620" />


---

### Indicadores de Compromiso (IoCs)
* **Equipo / Usuario:** `win-3450` / `michael.ascot`
* **Remitente Phishing:** john@hatmakereurope[.]xyz
* **Archivos maliciosos:** `ImportantInvoice-Febrary.zip` / `invioce.pdf.lnk`
* **URL de descarga (Payload):** `hxxps://raw.githubusercontent[.]com/besimorhino/powercat/master/powercat.ps1`
* **Servidor C2 (Reverse Shell):** `2.tcp.ngrok[.]io` (Puerto `19282`)
* **Dominio de exfiltración DNS:** `haz4rdw4re[.]io`


### Acciones recomendadas
1. Aislar inmediatamente el equipo `win-3450` de la red.
2. Bloquear los dominios `2.tcp.ngrok[.]io` y `haz4rdw4re[.]io` en el firewall, proxy y DNS.
3. Borrar el correo con el adjunto `ImportantInvoice-Febrary.zip` de todas las bandejas de entrada.
4. Resetear la contraseña y cerrar las sesiones activas del usuario `michael.ascot`.
