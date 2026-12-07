-- +goose Up
-- Expand global software_patterns toward Axence-like license matching coverage.

INSERT INTO software_patterns (tenant_id, name, publisher_regex, product_regex, category)
VALUES
  (NULL, 'JetBrains IntelliJ', '(?i)jetbrains', '(?i)intellij', 'development'),
  (NULL, 'JetBrains Rider', '(?i)jetbrains', '(?i)rider', 'development'),
  (NULL, 'JetBrains PyCharm', '(?i)jetbrains', '(?i)pycharm', 'development'),
  (NULL, 'JetBrains WebStorm', '(?i)jetbrains', '(?i)webstorm', 'development'),
  (NULL, 'Visual Studio Code', '(?i)microsoft', '(?i)visual studio code|vscode', 'development'),
  (NULL, 'Adobe Photoshop', '(?i)adobe', '(?i)photoshop', 'creative'),
  (NULL, 'Adobe Illustrator', '(?i)adobe', '(?i)illustrator', 'creative'),
  (NULL, 'Adobe Premiere', '(?i)adobe', '(?i)premiere', 'creative'),
  (NULL, 'LibreOffice', '(?i)the document foundation|libreoffice', '(?i)libreoffice', 'productivity'),
  (NULL, 'OpenOffice', '(?i)apache|openoffice', '(?i)openoffice', 'productivity'),
  (NULL, 'Dropbox', '(?i)dropbox', '(?i)dropbox', 'cloud'),
  (NULL, 'OneDrive', '(?i)microsoft', '(?i)onedrive', 'cloud'),
  (NULL, 'Google Drive', '(?i)google', '(?i)google drive|backup and sync|drive for desktop', 'cloud'),
  (NULL, 'Citrix Workspace', '(?i)citrix', '(?i)workspace|receiver', 'remote'),
  (NULL, 'Cisco AnyConnect', '(?i)cisco', '(?i)anyconnect|secure client', 'security'),
  (NULL, 'OpenVPN', '(?i)openvpn', '(?i)openvpn', 'security'),
  (NULL, 'WireGuard', '(?i)wireguard', '(?i)wireguard', 'security'),
  (NULL, 'Malwarebytes', '(?i)malwarebytes', '(?i)malwarebytes', 'security'),
  (NULL, 'ESET Endpoint', '(?i)eset', '(?i)endpoint|nod32', 'security'),
  (NULL, 'SolidWorks', '(?i)dassault|solidworks', '(?i)solidworks', 'cad'),
  (NULL, 'Autodesk Inventor', '(?i)autodesk', '(?i)inventor', 'cad'),
  (NULL, 'Autodesk Revit', '(?i)autodesk', '(?i)revit', 'cad'),
  (NULL, 'SketchUp', '(?i)trimble|sketchup', '(?i)sketchup', 'cad'),
  (NULL, 'SAP GUI', '(?i)sap', '(?i)sap gui|sap frontend', 'erp'),
  (NULL, 'Oracle Java', '(?i)oracle', '(?i)java.*(se|runtime|jdk)', 'runtime'),
  (NULL, 'Mozilla Thunderbird', '(?i)mozilla', '(?i)thunderbird', 'mail'),
  (NULL, 'Microsoft Outlook', '(?i)microsoft', '(?i)outlook', 'mail'),
  (NULL, 'Power BI Desktop', '(?i)microsoft', '(?i)power bi', 'analytics'),
  (NULL, 'Tableau Desktop', '(?i)tableau|salesforce', '(?i)tableau', 'analytics'),
  (NULL, 'Notion', '(?i)notion', '(?i)notion', 'productivity')
ON CONFLICT (name) WHERE tenant_id IS NULL DO NOTHING;

-- +goose Down
DELETE FROM software_patterns WHERE tenant_id IS NULL AND name IN (
  'JetBrains IntelliJ','JetBrains Rider','JetBrains PyCharm','JetBrains WebStorm',
  'Visual Studio Code','Adobe Photoshop','Adobe Illustrator','Adobe Premiere',
  'LibreOffice','OpenOffice','Dropbox','OneDrive','Google Drive','Citrix Workspace',
  'Cisco AnyConnect','OpenVPN','WireGuard','Malwarebytes','ESET Endpoint',
  'SolidWorks','Autodesk Inventor','Autodesk Revit','SketchUp','SAP GUI',
  'Oracle Java','Mozilla Thunderbird','Microsoft Outlook','Power BI Desktop',
  'Tableau Desktop','Notion'
);
