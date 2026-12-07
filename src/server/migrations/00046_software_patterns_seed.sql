-- +goose Up
-- Expand global software_patterns catalog for license matching (tenant_id IS NULL).

CREATE UNIQUE INDEX IF NOT EXISTS software_patterns_global_name_uidx
  ON software_patterns (name) WHERE tenant_id IS NULL;

INSERT INTO software_patterns (tenant_id, name, publisher_regex, product_regex, category)
VALUES
  (NULL, 'Microsoft Windows', '(?i)microsoft', '(?i)windows (10|11|server)', 'os'),
  (NULL, 'Microsoft SQL Server', '(?i)microsoft', '(?i)sql server', 'database'),
  (NULL, 'Microsoft Visual Studio', '(?i)microsoft', '(?i)visual studio', 'development'),
  (NULL, 'Microsoft Teams', '(?i)microsoft', '(?i)teams', 'collaboration'),
  (NULL, 'Microsoft Edge', '(?i)microsoft', '(?i)edge', 'browser'),
  (NULL, 'Zoom', '(?i)zoom', '(?i)zoom', 'collaboration'),
  (NULL, 'Slack', '(?i)slack', '(?i)slack', 'collaboration'),
  (NULL, 'Docker Desktop', '(?i)docker', '(?i)docker', 'development'),
  (NULL, 'Git', '(?i)git', '(?i)git for windows|git version', 'development'),
  (NULL, 'Python', '(?i)python', '(?i)python 3', 'development'),
  (NULL, 'Node.js', '(?i)nodejs|openjs', '(?i)node\\.js', 'development'),
  (NULL, 'Java Runtime', '(?i)oracle|temurin|adoptium|amazon', '(?i)java|jre|jdk', 'runtime'),
  (NULL, 'VMware Workstation', '(?i)vmware', '(?i)workstation|player', 'virtualization'),
  (NULL, 'VirtualBox', '(?i)oracle', '(?i)virtualbox', 'virtualization'),
  (NULL, 'WinRAR', '(?i)winrar|rarlab', '(?i)winrar', 'utility'),
  (NULL, 'Notepad++', '(?i)notepad\\+\\+', '(?i)notepad\\+\\+', 'utility'),
  (NULL, 'PuTTY', '(?i)simon tatham', '(?i)putty', 'utility'),
  (NULL, 'Wireshark', '(?i)wireshark', '(?i)wireshark', 'network'),
  (NULL, 'FortiClient', '(?i)fortinet', '(?i)forticlient', 'security'),
  (NULL, 'CrowdStrike Falcon', '(?i)crowdstrike', '(?i)falcon', 'security'),
  (NULL, 'Symantec Endpoint', '(?i)broadcom|symantec', '(?i)endpoint protection', 'security'),
  (NULL, 'Kaspersky', '(?i)kaspersky', '(?i)kaspersky', 'security'),
  (NULL, 'AutoCAD', '(?i)autodesk', '(?i)autocad', 'cad'),
  (NULL, 'Skype', '(?i)skype|microsoft', '(?i)skype', 'collaboration')
ON CONFLICT (name) WHERE tenant_id IS NULL DO NOTHING;

-- +goose Down
DROP INDEX IF EXISTS software_patterns_global_name_uidx;