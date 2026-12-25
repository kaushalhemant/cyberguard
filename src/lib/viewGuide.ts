// Plain-language guide data shown in the in-app "Guide" panel.
// Shared with the sidebar so menu labels, descriptions and help stay in sync.

export interface GuideTerm {
  term: string;
  plain: string;
}

export interface ViewGuide {
  title: string;
  what: string;
  steps: string[];
  terms: GuideTerm[];
}

export interface ToolItem {
  id: string;
  label: string;
  hint: string;
}

export interface ToolGroup {
  label: string;
  items: ToolItem[];
}

export const TOOL_INDEX: ToolGroup[] = [
  {
    label: 'Start',
    items: [
      { id: 'command-center', label: 'Overview', hint: 'Home screen. Summary of findings, cases and shortcuts.' },
      { id: 'threat-radar', label: 'Threat Map', hint: 'World map of recent threat reports.' }
    ]
  },
  {
    label: 'Threat intel',
    items: [
      { id: 'stix-bundler', label: 'Threat Intel Export', hint: 'Make a STIX file to share an indicator with other tools.' },
      { id: 'satellite-mesh', label: 'Satellite & Quantum Link', hint: 'Status of the simulated satellite and quantum link network.' }
    ]
  },
  {
    label: 'Check & investigate',
    items: [
      { id: 'url-scanner', label: 'URL & Phishing Check', hint: 'Test a web link for phishing signs.' },
      { id: 'osint-inspector', label: 'IP & Domain Lookup', hint: 'Find public details about an IP address or domain.' },
      { id: 'hash-forensics', label: 'File Hash Check', hint: 'Check a file hash against known malware.' },
      { id: 'deepfake-detection', label: 'Deepfake Media Check', hint: 'Look for AI signs in an image or video.' }
    ]
  },
  {
    label: 'Vulnerabilities',
    items: [
      { id: 'cve-database', label: 'Vulnerability Database', hint: 'Search official CVE records and severity scores.' },
      { id: 'email-breach', label: 'Email Breach Check', hint: 'See if an email address was in a data breach.' }
    ]
  },
  {
    label: 'Incidents & cases',
    items: [
      { id: 'siem-incidents', label: 'Incidents & Triage', hint: 'Open, track and close incident cases.' },
      { id: 'ai-soc-swarm', label: 'AI Agent Swarm', hint: 'Status of the AI helper agents. Offline until workers are set up.' },
      { id: 'pqc-audit', label: 'Quantum Readiness', hint: 'Check a site for old encryption and compare safer options.' }
    ]
  },
  {
    label: 'Privacy & trust',
    items: [
      { id: 'compliance-settings', label: 'Privacy & Compliance', hint: 'How data is handled, and how to erase session data.' }
    ]
  }
];

export const VIEW_GUIDES: Record<string, ViewGuide> = {
  'command-center': {
    title: 'Overview',
    what: 'This is your home screen. It shows what was checked recently and what needs attention now.',
    steps: [
      'Read the four summary cards at the top.',
      'Open "Try a Sample Check" to run a real scan with example data.',
      'Use the left menu to open a specific tool.'
    ],
    terms: [
      { term: 'Indicator', plain: 'A clue about an attack, such as a bad link, file hash or IP address.' },
      { term: 'Rule based', plain: 'The same input always gives the same result. No guesswork.' }
    ]
  },
  'threat-radar': {
    title: 'Threat Map',
    what: 'Shows where recent threat activity was reported around the world.',
    steps: [
      'Look at the map to see active regions.',
      'Read the report list to see each item and its source.',
      'Use the data to decide what to check next.'
    ],
    terms: [
      { term: 'IOC', plain: 'Indicator of compromise. A clue that a system was attacked.' },
      { term: 'Feed', plain: 'A live list of reports from an outside source.' }
    ]
  },
  'stix-bundler': {
    title: 'Threat Intel Export',
    what: 'Turns one indicator into a STIX file that other security tools can read.',
    steps: [
      'Type the domain, IP or file hash you want to share.',
      'Pick the indicator type from the list.',
      'Click Generate, then copy or download the JSON.'
    ],
    terms: [
      { term: 'STIX', plain: 'A standard file format for sharing threat information between tools.' },
      { term: 'JSON', plain: 'A text format that computers read. You can open it in any text editor.' }
    ]
  },
  'satellite-mesh': {
    title: 'Satellite & Quantum Link',
    what: 'A monitor for a simulated satellite network and quantum-safe links.',
    steps: [
      'Check the four status cards at the top.',
      'Read the node list to see each satellite and its ground station.'
    ],
    terms: [
      { term: 'QKD', plain: 'Quantum key distribution. A method to share a secret key safely.' },
      { term: 'FIPS 140-3', plain: 'A US government standard for checking hardware security.' }
    ]
  },
  'url-scanner': {
    title: 'URL & Phishing Check',
    what: 'Checks a web link for phishing signs, such as a look-alike domain or a weak certificate.',
    steps: [
      'Paste the full link, including https://.',
      'Click Execute to run the check.',
      'Read the risk score and the reasons listed below it.'
    ],
    terms: [
      { term: 'Phishing', plain: 'A fake site or message that tries to steal login details or money.' },
      { term: 'Typosquatting', plain: 'A domain name that copies a real brand with small changes.' },
      { term: 'SSL / TLS', plain: 'The certificate that proves a site is who it says it is.' }
    ]
  },
  'osint-inspector': {
    title: 'IP & Domain Lookup',
    what: 'Looks up public information about an IP address or domain: owner, location, network and DNS data.',
    steps: [
      'Enter an IP address or a domain name.',
      'Click the lookup button.',
      'Review the owner, location and network details.'
    ],
    terms: [
      { term: 'OSINT', plain: 'Open source intelligence. Information that anyone can find from public sources.' },
      { term: 'ASN', plain: 'Autonomous system number. The ID of the network that owns an IP range.' },
      { term: 'DNS', plain: 'The phone book of the internet. It links names to IP addresses.' }
    ]
  },
  'hash-forensics': {
    title: 'File Hash Check',
    what: 'Checks a file fingerprint (hash) against known malware lists. The file itself is never uploaded.',
    steps: [
      'Paste the MD5 or SHA-256 hash of the file.',
      'Optionally add the file name.',
      'Click Execute and read the verdict.'
    ],
    terms: [
      { term: 'Hash', plain: 'A short code made from a file. It works like a fingerprint for that file.' },
      { term: 'Malware', plain: 'Software made to harm or spy on a system.' },
      { term: 'Entropy', plain: 'A measure of how random a file looks. High entropy can mean a file is packed or encrypted.' }
    ]
  },
  'deepfake-detection': {
    title: 'Deepfake Media Check',
    what: 'Checks an image or video for signs that it was made or changed by AI.',
    steps: [
      'Pick a sample, or upload your own image or video.',
      'Click Analyze.',
      'Read the score and the signals it found.'
    ],
    terms: [
      { term: 'Deepfake', plain: 'An image, video or voice made or changed by AI to look real.' },
      { term: 'Forensics', plain: 'The careful study of evidence to learn what happened.' }
    ]
  },
  'cve-database': {
    title: 'Vulnerability Database',
    what: 'Searches official vulnerability records from the NIST National Vulnerability Database. Each record has an ID, a severity score and a fix.',
    steps: [
      'Type a CVE ID, product name or keyword.',
      'Click Search.',
      'Read the CVSS score and open the record for details.'
    ],
    terms: [
      { term: 'CVE', plain: 'Common Vulnerabilities and Exposures. A numbered entry for a known security flaw.' },
      { term: 'CVSS', plain: 'A score from 0 to 10 that says how serious a flaw is.' },
      { term: 'CWE', plain: 'The weakness type, for example a buffer overflow.' }
    ]
  },
  'email-breach': {
    title: 'Email Breach Check',
    what: 'Checks if an email address appears in known data breaches.',
    steps: [
      'Enter the email address.',
      'Click Execute Breach Audit.',
      'Read the breach count and the risk score.'
    ],
    terms: [
      { term: 'Data breach', plain: 'When private data is stolen or leaked from a service.' },
      { term: 'Zero retention', plain: 'The app does not save your search. The email is dropped after the check.' }
    ]
  },
  'siem-incidents': {
    title: 'Incidents & Triage',
    what: 'A case list for suspicious events. Open a case to update its status and add notes.',
    steps: [
      'Click New Case to log an incident.',
      'Open a case to see its details.',
      'Change the status as the work moves forward.'
    ],
    terms: [
      { term: 'SIEM', plain: 'Security information and event management. It collects security alerts in one place.' },
      { term: 'Triage', plain: 'The first review that sets how urgent a case is.' },
      { term: 'MITRE ATT&CK', plain: 'A public list of how attackers work, with an ID for each method.' }
    ]
  },
  'ai-soc-swarm': {
    title: 'AI Agent Swarm',
    what: 'Shows the AI helper agents. They stay offline until the needed services are set up. The page lists what is missing.',
    steps: [
      'Read the status cards to see what each agent needs.',
      'Use Test Worker RPC Node to check the connection.',
      'Playbooks stay locked until a real worker is connected.'
    ],
    terms: [
      { term: 'Agent', plain: 'A small AI program that does one job.' },
      { term: 'Worker node', plain: 'The server that runs the agent.' },
      { term: 'RPC', plain: 'A way for programs to call each other over a network.' }
    ]
  },
  'pqc-audit': {
    title: 'Quantum Readiness',
    what: 'Checks if a website uses old encryption that future quantum computers could break, and shows safer options.',
    steps: [
      'Enter a domain name or pick a preset.',
      'Click Audit to see the current encryption.',
      'Use the simulator to compare RSA, ECC and ML-KEM.'
    ],
    terms: [
      { term: 'PQC', plain: 'Post-quantum cryptography. New methods built to resist quantum computers.' },
      { term: 'ML-KEM', plain: 'A new key exchange standard, also called Kyber.' },
      { term: 'Harvest now, decrypt later', plain: 'An attacker saves encrypted data today to read it later with a quantum computer.' }
    ]
  },
  'compliance-settings': {
    title: 'Privacy & Compliance',
    what: 'Explains how data is handled in this app and lets you erase saved session data.',
    steps: [
      'Read the three promises about data handling.',
      'Use Erase session data to delete saved scans and cases.'
    ],
    terms: [
      { term: 'GDPR', plain: 'The data protection law of the European Union.' },
      { term: 'Zero retention', plain: 'Data is kept only while a check runs and is not stored.' }
    ]
  }
};

export function getViewGuide(tab: string): ViewGuide {
  return VIEW_GUIDES[tab] || VIEW_GUIDES['command-center'];
}
