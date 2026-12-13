# Hack The Box Sherlock: ShellForSell — Write-up Forense

- **Plataforma:** Hack The Box (Sherlocks — DFIR)
- **Desafío:** [ShellForSell](https://app.hackthebox.com/sherlocks/ShellForSell)
- **Usuario:** `Quuaatroo`
- **Rank obtenido:** `#554`
- **Artefactos analizados:** Recolección UAC (`uac-admsrv01.tar.gz`) — Apache2 logs, WordPress `debug.log`, `auth.log`, `bodyfile` y salidas de *live response*.

---

## 1. Resumen Ejecutivo

El servidor `admsrv01`  (`192.168.72.164`), que alojaba una instancia de **WordPress 6.9.x** sobre Apache2 y MySQL, fue comprometido desde la dirección IP atacante `192.168.72.131`.

Tras una fase de reconocimiento automatizado con **WPScan v3.8.28**, el atacante explotó mediante la herramienta `wp2shell` una cadena de ejecución remota de código sin autenticación en WordPress Core (**CVE-2026-60137** + **CVE-2026-63030**), creando cuentas de administrador temporales (`wp2_*`) e instalando plugins maliciosos con *web shells* en PHP. Posteriormente, aprovechó la reutilización de contraseñas entre el panel de WordPress y el sistema operativo para autenticarse vía **SSH como `root`**, estableció persistencia mediante clave pública en `/root/.ssh/authorized_keys`, volcó todas las bases de datos MySQL en `/root/config.sql` y exfiltró el respaldo vía **SFTP**.

---

## 2. Verificación de Resolución

![Verificación ShellForSell HTB](./verificacioncorrecta.png)


---

## 3. Línea de Tiempo del Incidente (UTC — 2026-07-31)

| Timestamp (UTC) | Fase / Evento | Evidencia Forense |
| :--- | :--- | :--- |
| `09:09:22` – `09:10:06` | Reconocimiento activo de WordPress, temas, plugins y backups de `wp-config.php`. | `access.log.1` (`User-Agent: WPScan v3.8.28`) |
| `09:15:14` | Explotación inicial de la cadena RCE (`/?rest_route=/batch/v1` + `WP_Query` SQLi). | `access.log.1` (`User-Agent: wp2shell`) y `debug.log` |
| `09:16:04` | Creación del primer administrador temporal (`wp2_9340b7bbc696`) con *timestamp* falso `2020-01-01 00:00:00` y subida del plugin `wp2shell_3bc0ab20.php`. | `access.log.1` y `debug.log` (`0x32303230...`) |
| `09:16:08` | Primera ejecución de comandos a nivel de SO (`id`), eliminación de `wp2_9340b7bbc696` y borrado de la primera shell. | `access.log.1` |
| `09:16:20` – `09:16:21` | Creación del segundo administrador (`wp2_758d54eed8a9`) y subida de la web shell principal `wp2shell_767ea7d9.php`. | `access.log.1` y `debug.log` |
| `09:16:24` – `09:18:26` | Enumeración interna vía web shell (`pwd`, `uname -a`, `ls -la /`, `cat /etc/passwd`, `ps aux`) y lectura de `wp-config.php`. | `access.log.1` |
| `09:18:38` | Limpieza de rastros en WordPress: eliminación del usuario `wp2_758d54eed8a9` y del directorio `wp2shell_767ea7d9`. | `access.log.1` |
| `09:23:10` | Acceso privilegiado exitoso por **SSH como `root`** desde `192.168.72.131` por reutilización de contraseña. | `auth.log` |
| `09:27:23` – `09:28:40` | Ejecución de `mysqldump -u root -p --all-databases > config.sql` (`1,487,161` bytes). | `bodyfile` (`crtime: 1785490043`, `mtime: 1785490120`) |
| `09:32:07` | Instalación de persistencia mediante clave pública RSA (`root@kali`) en `/root/.ssh/authorized_keys`. | `bodyfile` y `/root/.ssh/authorized_keys` |
| `09:33:41` | Exfiltración de `/root/config.sql` vía SFTP (`atime: 1785490421`) y posterior eliminación del dump. | `bodyfile` y `auth.log` |

---

## 4. Análisis Técnico y Evidencia

### 4.1 Explotación Web (`CVE-2026-60137` + `CVE-2026-63030`)
En `/var/log/apache2/access.log.1` se observa el envío de peticiones `POST /?rest_route=/batch/v1` con agente `wp2shell`:

```text
192.168.72.131 - - [31/Jul/2026:09:15:14 +0000] "POST /?rest_route=/batch/v1 HTTP/1.1" 207 9732 "-" "wp2shell"
```

En `/var/www/html/wordpress/wp-content/debug.log` quedó registrada la inyección SQL `UNION ALL SELECT` sobre `WP_Query` (`author__not_in`), junto con la codificación hexadecimal `0x323032302d30312d30312030303a30303a3030` (`2020-01-01 00:00:00`) empleada para falsificar las marcas de tiempo en la base de datos:

```sql
WHERE 1=1 AND wp_posts.post_author NOT IN (1) AND 1=0 UNION ALL SELECT 0,1,0x323032302d30312d30312030303a30303a3030,...
```

### 4.2 Ejecución Remota de Comandos (Web Shell)
Tras autenticarse con el usuario administrador inyectado `wp2_758d54eed8a9`, el atacante subió el paquete malicioso mediante `/wp-admin/update.php?action=upload-plugin`, alojando la web shell en `/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php`:

```text
192.168.72.131 - - [31/Jul/2026:09:16:32 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=cd+%2Fvar%2Fwww%2Fhtml%2Fwordpress%2Fwp-content%2Fplugins%2Fwp2shell_767ea7d9+2%3E%2Fdev%2Fnull%3B+uname+-a... HTTP/1.1" 200 410 "-" "wp2shell"
```

### 4.3 Movimiento Lateral, Persistencia y Exfiltración
1. **Reutilización de credenciales:** Con acceso de lectura a `/var/www/html/wordpress/wp-config.php`, el atacante reutilizó la contraseña para iniciar sesión como `root` vía SSH a las `2026-07-31 09:23:10`.
2. **Persistencia:** Añadió su clave pública SSH en `/root/.ssh/authorized_keys` terminada en el comentario `root@kali`.
3. **Volcado de bases de datos:** Ejecutó `mysqldump -u root -p --all-databases > config.sql`, generando un archivo de `1,487,161` bytes que luego descargó mediante SFTP antes de borrarlo.

---

## 5. Resumen de Hallazgos (Tareas del Desafío)

| Tarea | Descripción | Respuesta |
| :--- | :--- | :--- |
| **Task 3** | CVEs encadenados para RCE | `CVE-2026-60137, CVE-2026-63030` |
| **Task 4** | Timestamp de explotación inicial | `2026-07-31 09:15:14` |
| **Task 5** | Timestamp falsificado (*spoofed*) en el backend | `2020-01-01 00:00:00` |
| **Task 6** | Primer RCE a nivel de sistema operativo | `2026-07-31 09:16:08` |
| **Task 7** | Ruta completa de la web shell principal | `/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php` |
| **Task 8** | Acceso SSH privilegiado por reutilización de clave | `2026-07-31 09:23:10` |
| **Task 9** | Archivo modificado para persistencia | `/root/.ssh/authorized_keys` |
| **Task 10** | Archivo con credenciales de base de datos | `/var/www/html/wordpress/wp-config.php` |
| **Task 11** | Comando completo de volcado de bases de datos | `mysqldump -u root -p --all-databases > config.sql` |
| **Task 12** | Timestamp de finalización del volcado | `2026-07-31 09:28:40` |
| **Task 13** | Usuario administrador de WordPress usado en la operación | `wp2_758d54eed8a9` |
| **Task 14** | Usuario y hostname de la máquina atacante | `root, kali` |

---

## 6. Controles y Políticas de Seguridad Recomendadas

1. **Gestión de Parches y Superficie de Ataque:** Actualizar WordPress Core a versiones parcheadas (`6.9.5` / `7.0.2` o superiores) y restringir el acceso público al endpoint `/wp-json/batch/v1` mediante reglas WAF.
2. **Segregación de Credenciales y Acceso Privilegiado:** Prohibir estrictamente la reutilización de contraseñas entre aplicaciones web, bases de datos y cuentas de sistema operativo. Deshabilitar `PermitRootLogin` en `/etc/ssh/sshd_config` y exigir autenticación exclusiva por llaves SSH con MFA/bastión.
3. **Hardening de WordPress en Producción:** Desactivar `WP_DEBUG` y `WP_DEBUG_LOG` en entornos productivos para evitar la exposición de errores SQL y rutas internas en `/wp-content/debug.log`, además de bloquear la instalación/edición de plugins desde el panel web (`DISALLOW_FILE_MODS`).
