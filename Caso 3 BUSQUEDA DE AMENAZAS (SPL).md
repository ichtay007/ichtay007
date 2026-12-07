# 🛡️ Bùsqueda de Amenazas en SPLUNK

Investigación de seguridad defensiva realizada en Splunk sobre registros de ejecución de procesos "win_eventlogs". El objetivo fue detectar cuentas impostoras, mecanismos de persistencia y abuso de binarios legítimos (**LOLBins**) dentro del departamento de Recursos Humanos.

* **SIEM:** Splunk Enterprise ("index=win_eventlogs")
* **Técnicas:** Triaje SOC L1, Análisis de Frecuencia, Detección de LOLBins
* **Marco de Referencia:** MITRE ATTCK
* **EMpleados del caso:**

IT Department

James,
Moin,
Katrina

HR department

Haroon,
Chris,
Diana

Marketing department

Bell,
Amelia,
Deepak

---

## 🔍 Metodología de Triaje e Investigación

### 1. Reconocimiento y volumen de eventos
Validación del rango temporal de los logs (marzo de 2022) y conteo total de eventos ingeridos (13,959 registros).
```splunk
index=win_eventlogs
```
<img width="1220" height="172" alt="image" src="https://github.com/user-attachments/assets/6f66255a-74ed-450c-8a52-ee704aa60ba9" />

---

### 2. Detección de cuenta impostora (Análisis de Usuarios)
Al auditar la lista de usuarios activos buscando anomalías, se detectó una cuenta falsa imitando a una empleada legítima (Amel1a con el número 1 en lugar de la letra i).
```splunk
index=win_eventlogs
| dedup UserName
```
* **Hallazgo:** La cuenta "Amel1a" registró actividad atípica con baja frecuencia frente al resto de usuarios corporativos.

<img width="509" height="421" alt="image" src="https://github.com/user-attachments/assets/13d29148-35d5-42d1-8462-9fa6755cfdf8" />


---

### 3. Detección de persistencia mediante Tareas Programadas
Revisión de creación de tareas programadas (`schtasks.exe`) para identificar intentos de persistencia en los equipos de Recursos Humanos.
```splunk
index=win_eventlogs ProcessName="*schtasks.exe*" 
```
* **Hallazgo:** El usuario Chris.fort ejecutó schtasks.exe para registrar una tarea programada sospechosa.

<img width="746" height="358" alt="image" src="https://github.com/user-attachments/assets/51ec9894-2af1-4f60-8166-9a0812a5f712" />


---

### 4. Detección de abuso de LOLBins y descarga de Payload (Rare Values)
Mediante la vista de **Rare Values** sobre el campo ProcessName, identifiqué un binario nativo de Windows (certutil.exe) apareciendo como un valor atípico de muy baja frecuencia.

<img width="443" height="406" alt="image" src="https://github.com/user-attachments/assets/e8041802-06d2-45d4-8dff-a3c96ded016d" />
<img width="1233" height="349" alt="image" src="https://github.com/user-attachments/assets/63d47645-b437-409a-99ba-c0de723d2557" />


Posteriormente, filtré directamente por certutil.exe para inspeccionar los argumentos de ejecución CommandLine y confirmar la descarga maliciosa:

* **Hallazgo:** El **4 de marzo de 2022**, el usuario **haroon** abusó de **certutil.exe** para descargar el payload malicioso **benign.exe** desde el servicio externo **controlc.com** (https://controlc.com/e4d11035).

<img width="1216" height="563" alt="image" src="https://github.com/user-attachments/assets/36bdfa70-2d90-4515-b393-4cd2d0e7cf4a" />

---

## 🚨 Indicadores de Compromiso (IoCs)

| Tipo | Indicador | Detalle |
| :--- | :--- | :--- |
| **Cuenta Impostora** | Amel1a | Suplantación de identidad |
| **Usuarios Comprometidos** | haroon, Chris.fort | Departamento de Recursos Humanos (HR) |
| **LOLBin Abusado** | certutil.exe | Ejecutado el 2022-03-04 |
| **URL / Dominio C2** | https://controlc.com/e4d11035 | Host de alojamiento externo (controlc.com) |
| **Payload Descargado** | benign.exe | Artefacto malicioso guardado en el host |

---

## 🗺️ Mapeo MITRE ATTaCK
* **T1053.005** – *Scheduled Task/Job: Scheduled Task* (schtasks.exe)
* **T1105** – *Ingress Tool Transfer* (Descarga mediante certutil.exe)
* **T1078** – *Valid Accounts* (Uso de cuenta impostora Amel1a y cuentas de HR)

## 🛡️ Acciones de Remediación Recomendadas
1. Aislar los *endpoints* asociados a haroon y Chris.fort, y deshabilitar de inmediato la cuenta impostora Amel1a.
2. Eliminar el binario benign.exe y la tarea programada maliciosa creada mediante schtasks.exe.
3. Bloquear el dominio controlc.com en el proxy/firewall corporativo y crear reglas de detección en Splunk para alertar el uso de certutil.exe con parámetros de descarga (-urlcache / -split).

