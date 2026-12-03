# Caso 2: Investigación de Tráfico de Red Sospechoso (Carnage)

* **Herramientas:** Wireshark, VirusTotal
* **Resultado:** Verdadero Positivo (Infección de Malware y C2 Confirmados)

---

### ¿Qué pasó?
Se recibió una captura de tráfico de red test.pcap para investigar actividad anómala reportada en el segmento interno. Siguiendo un enfoque de análisis de red de arriba hacia abajo, identifiqué el equipo con mayor volumen de tráfico sospechoso, reconstruí la descarga de un archivo comprimido desde un dominio desconocido y rastreé las conexiones posteriores hacia servidores externos de Comando y Control (C2).

---

### Pasos que seguí en Wireshark

**1. Buscar descargas de archivos en el tráfico web**
Como punto de partida para ver qué archivos entraron a la red desde internet, filtré las peticiones web salientes (`GET`):
```text
http.request.method == "GET"
```
* **Lo que encontré:** Entre el tráfico de navegación normal, llamó la atención una petición desde el equipo interno `10.9.23.102` descargando un archivo llamado `documents.zip` desde `attirenepal[.]com` (`85.187.128[.]24`).

<img width="677" height="127" alt="Captura de pantalla 2026-12-02 210035" src="https://github.com/user-attachments/assets/cc89ad94-01b2-4f54-badb-6182d26fa020" />


---

**2. Revisar qué hizo el equipo `10.9.23.102` después de la descarga**
Una vez identificado el equipo sospechoso (`10.9.23.102`), aislé sus consultas DNS para ver a qué otros dominios intentó conectarse tras descargar el `.zip`:
```text
dns && ip.src == 10.9.23.102
```
* **Lo que encontré:** Minutos después de la descarga, el equipo realizó consultas hacia tres dominios que no corresponden a tráfico corporativo habitual (`finejewels[.]com[.]au`, `thietbiagt[.]com` y `new.americold[.]com`), indicio de descarga de componentes secundarios.

<img width="627" height="13" alt="image" src="https://github.com/user-attachments/assets/f72806bd-e44c-4338-bded-9011b43435e3" />
<img width="625" height="23" alt="image" src="https://github.com/user-attachments/assets/870fc065-37fe-479e-8d01-1530a39eb5b9" />




---

**3. Buscar tráfico de salida o reportes hacia servidores externos**
Para comprobar si el equipo quedó bajo control remoto, filtré las peticiones HTTP de envío de datos POST originadas desde esa misma IP:
```text
http.request.method == "POST" && ip.src == 10.9.23.102
```
* **Lo que encontré:** Se detectó tráfico automatizado cada 25 segundos hacia la IP 208.91.128[.]6 maldivehost[.]net enviando cadenas codificadas en Base64 en la URL, además de peticiones `POST` hacia el servidor `185.106.96[.]158`, confirmando comunicación activa de Comando y Control (C2).

<img width="928" height="176" alt="image" src="https://github.com/user-attachments/assets/7cf9031a-66b5-4ba0-bc80-f4a2b8897bcf" />


---

### Indicadores de Compromiso (IoCs)
* **Equipo Afectado (IP / MAC):** `10.9.23.102` / `00:08:02:1c:47:ae`
* **Dominio / IP inicial:** `attirenepal[.]com` (`85.187.128[.]24`)
* **Archivo malicioso:** `documents.zip`
* **Dominios secundarios:** `finejewels[.]com[.]au`, `thietbiagt[.]com`, `new.americold[.]com`
* **Servidores C2:** `208.91.128[.]6` (`maldivehost[.]net`), `185.106.96[.]158`

---

### Acciones recomendadas
1. Aislar inmediatamente el equipo `10.9.23.102` de la red corporativa.
2. Bloquear las IPs `85.187.128[.]24`, `208.91.128[.]6`, `185.106.96[.]158` y todos los dominios identificados en el firewall, proxy y DNS.
3. Revisar los registros históricos de red para verificar si algún otro equipo interno consultó estos mismos indicadores.
4. Realizar limpieza profunda o reimagen del sistema operativo del equipo afectado.
