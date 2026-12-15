// Package demo builds a synthetic, /etc-like tree in a temporary directory
// and mutates it in the background, so the dashboard can show live events
// without touching any real system files.
package demo

import (
	"io/fs"
	"os"
	"path/filepath"
)

// File is one file of the synthetic tree.
type File struct {
	Path string // slash separated, relative to the tree root
	Mode fs.FileMode
	Body string
}

// Files returns the synthetic tree. Host names use example.com and
// addresses come from the RFC 5737 documentation ranges.
func Files() []File {
	return []File{
		{"hostname", 0o644, "web-01.example.com\n"},
		{"hosts", 0o644, "127.0.0.1\tlocalhost\n192.0.2.10\tweb-01.example.com web-01\n192.0.2.20\tdb-01.example.com db-01\n"},
		{"resolv.conf", 0o644, "search example.com\nnameserver 192.0.2.53\nnameserver 198.51.100.53\n"},
		{"passwd", 0o644, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ndeploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n"},
		{"group", 0o644, "root:x:0:\nsudo:x:27:deploy\nwww-data:x:33:\ndeploy:x:1000:\n"},
		{"shadow", 0o640, "root:*:19700:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\nwww-data:*:19700:0:99999:7:::\ndeploy:!:19700:0:99999:7:::\n"},
		{"sudoers", 0o440, "Defaults\tenv_reset\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n"},
		{"sudoers.d/deploy", 0o440, "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n"},
		{"fstab", 0o644, "UUID=0000-demo / ext4 defaults 0 1\ntmpfs /tmp tmpfs nosuid,nodev 0 0\n"},
		{"crontab", 0o644, "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"},
		{"cron.d/backup", 0o644, "30 2 * * * root /usr/local/bin/backup --target backup.example.com\n"},
		{"cron.d/logrotate", 0o644, "0 4 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n"},
		{"ssh/sshd_config", 0o644, "Port 22\nPermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\nAllowUsers deploy\n"},
		{"ssh/ssh_config", 0o644, "Host *\n    HashKnownHosts yes\n    StrictHostKeyChecking ask\n"},
		{"ssh/ssh_host_ed25519_key", 0o600, "-----BEGIN DEMO KEY-----\nZGVtbyBrZXkgbWF0ZXJpYWwsIG5vdCBhIHJlYWwga2V5\n-----END DEMO KEY-----\n"},
		{"ssh/ssh_host_ed25519_key.pub", 0o644, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIdemo root@web-01.example.com\n"},
		{"nginx/nginx.conf", 0o644, "user www-data;\nworker_processes auto;\nevents { worker_connections 768; }\nhttp { include /etc/nginx/sites-enabled/*; }\n"},
		{"nginx/sites-enabled/example.com.conf", 0o644, "server {\n    listen 443 ssl;\n    server_name example.com www.example.com;\n    root /var/www/example.com;\n}\n"},
		{"nginx/sites-enabled/api.example.com.conf", 0o644, "server {\n    listen 443 ssl;\n    server_name api.example.com;\n    location / { proxy_pass http://127.0.0.1:8080; }\n}\n"},
		{"ssl/certs/example.com.pem", 0o644, "-----BEGIN DEMO CERTIFICATE-----\nZXhhbXBsZS5jb20gZGVtbyBjZXJ0aWZpY2F0ZQ==\n-----END DEMO CERTIFICATE-----\n"},
		{"ssl/private/example.com.key", 0o600, "-----BEGIN DEMO PRIVATE KEY-----\nZXhhbXBsZS5jb20gZGVtbyBrZXk=\n-----END DEMO PRIVATE KEY-----\n"},
		{"systemd/system/app.service", 0o644, "[Unit]\nDescription=example app\n[Service]\nUser=deploy\nExecStart=/usr/local/bin/app --listen 127.0.0.1:8080\n[Install]\nWantedBy=multi-user.target\n"},
		{"systemd/system/backup.timer", 0o644, "[Timer]\nOnCalendar=*-*-* 02:30:00\n[Install]\nWantedBy=timers.target\n"},
		{"profile.d/locale.sh", 0o644, "export LANG=C.UTF-8\n"},
		{"profile.d/path.sh", 0o644, "export PATH=\"$PATH:/usr/local/bin\"\n"},
		{"ld.so.conf", 0o644, "include /etc/ld.so.conf.d/*.conf\n"},
		{"pam.d/sshd", 0o644, "auth required pam_unix.so\naccount required pam_nologin.so\n"},
		{"pam.d/sudo", 0o644, "auth required pam_unix.so\nsession required pam_limits.so\n"},
	}
}

// Build writes the synthetic tree to dir/etc and returns that path.
// Directories get mode 0750; files are created 0600 and then given the
// mode they would have on a real system.
func Build(dir string) (string, error) {
	root := filepath.Join(dir, "etc")
	if err := os.MkdirAll(root, 0o750); err != nil {
		return "", err
	}
	for _, f := range Files() {
		if err := writeFile(root, f); err != nil {
			return "", err
		}
	}
	return root, nil
}

func writeFile(root string, f File) error {
	p := filepath.Join(root, filepath.FromSlash(f.Path))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return writeBody(p, f.Body, f.Mode)
}

// writeBody writes a file and gives it its final mode, temporarily making
// an existing read-only file writable first.
func writeBody(p, body string, mode fs.FileMode) error {
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		return err
	}
	return os.Chmod(p, mode) // #nosec G302 -- the demo mimics the modes of a real /etc
}
