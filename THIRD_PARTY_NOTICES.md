# Third-Party Notices

DfNetX / DfNetX Core is licensed under the MIT License (see [LICENSE](LICENSE)).
It depends on, orchestrates, or embeds material from the third parties listed below.
Each component remains under its own license; nothing here changes those terms.

This file is an inventory prepared to support license compliance. It is not legal advice.
License names are taken from each package's own metadata or the cited upstream page and
should be re-checked whenever a version pin changes.

## 1. Python dependencies

These packages are installed with `pip` from PyPI. They are **not vendored** in this
repository. If you redistribute them (for example inside a Docker image or a wheel
bundle), include each package's license text and, for Apache-2.0 packages, any upstream
`NOTICE` file.

Method: `pip-licenses` over the transitive closure of `requirements.txt` (core) and
`requirements-optional.txt` (optional). Where an installed version differed from the pin,
the installed version is listed (uvicorn 0.54.0 vs pin 0.30.1, jsonschema 4.25.1 vs pin
4.22.0, pydantic-settings 2.16.1 vs pin 2.3.3); the license is assumed unchanged across
those releases but was not checked per release.

### 1a. Core (`requirements.txt`, including transitive dependencies)

| Package | Version audited | License (as declared in package metadata) | Project URL |
|---|---|---|---|
| aiofiles | 23.2.1 | Apache Software License | https://github.com/Tinche/aiofiles |
| annotated-doc | 0.0.5 | MIT | https://github.com/fastapi/annotated-doc |
| annotated-types | 0.8.0 | MIT | https://github.com/annotated-types/annotated-types |
| anyio | 4.15.1 | MIT | https://anyio.readthedocs.io/en/stable/versionhistory.html |
| attrs | 26.1.0 | MIT | https://www.attrs.org/en/stable/changelog.html |
| bcrypt | 5.0.0 | Apache Software License | https://github.com/pyca/bcrypt/ |
| certifi | 2026.10.23 | Mozilla Public License 2.0 (MPL 2.0) | https://github.com/certifi/python-certifi |
| chardet | 7.7.0 | 0BSD | https://github.com/chardet/chardet |
| charset-normalizer | 3.5.2 | MIT | https://github.com/jawah/charset_normalizer/blob/master/CHANGELOG.md |
| click | 8.4.2 | BSD-3-Clause | https://github.com/pallets/click/ |
| fastapi | 0.161.1 | MIT | https://github.com/fastapi/fastapi |
| h11 | 0.16.0 | MIT License | https://github.com/python-hyper/h11 |
| httptools | 0.9.0 | MIT | https://github.com/MagicStack/httptools |
| idna | 3.20 | BSD-3-Clause | https://github.com/kjd/idna |
| importlib_metadata | 8.7.1 | Apache-2.0 | https://github.com/python/importlib_metadata |
| jsonschema | 4.25.1 | MIT | https://github.com/python-jsonschema/jsonschema |
| jsonschema-specifications | 2025.9.1 | MIT | https://github.com/python-jsonschema/jsonschema-specifications |
| numpy | 2.5.4 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | https://numpy.org |
| opentelemetry-api | 1.37.0 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-api |
| passlib | 1.7.4 | BSD | https://passlib.readthedocs.io |
| pillow | 13.0.0 | MIT-CMU | https://python-pillow.org |
| pydantic | 2.13.4 | MIT | https://github.com/pydantic/pydantic |
| pydantic-settings | 2.16.1 | MIT | https://github.com/pydantic/pydantic-settings |
| pydantic_core | 2.46.4 | MIT | https://github.com/pydantic |
| PyJWT | 2.15.1 | MIT | https://github.com/jpadilla/pyjwt |
| python-dotenv | 1.2.4 | BSD-3-Clause | https://github.com/theskumar/python-dotenv |
| python-multipart | 0.0.32 | Apache-2.0 | https://github.com/Kludex/python-multipart |
| PyYAML | 6.0.1 | MIT License | https://pyyaml.org/ |
| referencing | 0.37.0 | MIT | https://github.com/python-jsonschema/referencing |
| reportlab | 4.2.2 | BSD License | https://www.reportlab.com/ |
| requests | 2.34.2 | Apache Software License | https://github.com/psf/requests |
| rpds-py | 2026.9.1 | MIT | https://github.com/crate-py/rpds |
| starlette | 1.9.0 | BSD-3-Clause | https://github.com/Kludex/starlette |
| typing-inspection | 0.4.4 | MIT | https://github.com/pydantic/typing-inspection |
| typing_extensions | 4.16.0 | PSF-2.0 | https://github.com/python/typing_extensions |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3/blob/main/CHANGES.rst |
| uvicorn | 0.54.0 | BSD-3-Clause | https://uvicorn.dev/ |
| uvloop | 0.23.0 | Apache Software License; MIT License | not declared in metadata (see https://pypi.org/project/uvloop/) |
| watchdog | 4.0.1 | Apache Software License | https://github.com/gorakhargosh/watchdog |
| watchfiles | 1.3.0 | MIT License | https://github.com/samuelcolvin/watchfiles |
| websockets | 12.0 | BSD License | https://github.com/python-websockets/websockets |
| zipp | 4.1.2 | MIT | https://github.com/jaraco/zipp |

### 1b. Optional AI SDKs (`requirements-optional.txt`: `openai`, `google-generativeai`)

Packages already listed in 1a are omitted. The optional set was resolved in a separate
environment, so a few shared packages resolved to slightly different versions there
(for example pydantic 2.14.1); their licenses are the same.

| Package | Version audited | License (as declared in package metadata) | Project URL |
|---|---|---|---|
| cffi | 2.1.1 | MIT-0 | https://cffi.readthedocs.io/en/latest/whatsnew.html |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography |
| distro | 1.9.0 | Apache Software License | https://github.com/python-distro/distro |
| google-ai-generativelanguage | 0.6.6 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-ai-generativelanguage |
| google-api-core | 2.30.3 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-api-core |
| google-api-python-client | 2.201.0 | Apache Software License | https://github.com/googleapis/google-api-python-client/ |
| google-auth | 2.62.0 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-auth |
| google-auth-httplib2 | 0.4.4 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-auth-httplib2 |
| google-generativeai | 0.7.2 | Apache Software License | https://github.com/google/generative-ai-python |
| googleapis-common-protos | 1.75.0 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/googleapis-common-protos |
| grpcio | 1.84.1 | Apache-2.0 | https://grpc.io |
| grpcio-status | 1.62.3 | Apache Software License | https://grpc.io |
| httpcore | 1.0.9 | BSD-3-Clause | https://www.encode.io/httpcore/ |
| httplib2 | 0.32.0 | MIT License | https://github.com/httplib2/httplib2 |
| httpx | 0.28.1 | BSD License | https://github.com/encode/httpx |
| openai | 1.35.3 | Apache-2.0 | https://github.com/openai/openai-python |
| proto-plus | 1.28.2 | Apache Software License | https://github.com/googleapis/google-cloud-python/tree/main/packages/proto-plus |
| protobuf | 4.25.9 | 3-Clause BSD License | https://developers.google.com/protocol-buffers/ |
| pyasn1 | 0.6.4 | BSD-2-Clause | https://github.com/pyasn1/pyasn1 |
| pyasn1_modules | 0.4.2 | BSD License | https://github.com/pyasn1/pyasn1-modules |
| pycparser | 3.12 | BSD-3-Clause | https://github.com/eliben/pycparser |
| pyparsing | 3.3.3 | MIT | https://github.com/pyparsing/pyparsing/ |
| sniffio | 1.3.1 | Apache Software License; MIT License | https://github.com/python-trio/sniffio |
| tqdm | 4.70.1 | MPL-2.0 AND MIT | https://tqdm.github.io |
| uritemplate | 4.2.0 | BSD 3-Clause OR Apache-2.0 | https://uritemplate.readthedocs.org |

### 1c. MPL-2.0 components: source availability

`certifi` and `tqdm` are licensed (in whole or part) under the Mozilla Public License 2.0,
a file-level copyleft license. They are used unmodified. If you distribute them, recipients
must be told where to obtain their source code:

- **certifi**: source at https://github.com/certifi/python-certifi and as the source
  distribution on https://pypi.org/project/certifi/
- **tqdm** (MPL-2.0 AND MIT; optional, via `openai`): source at https://github.com/tqdm/tqdm
  and as the source distribution on https://pypi.org/project/tqdm/
- MPL-2.0 text: https://www.mozilla.org/en-US/MPL/2.0/

MPL-2.0 does not extend to DfNetX's own source files.

No dependency in either set is licensed under GPL, AGPL or LGPL.

## 2. Orchestrated components (pulled at runtime, not redistributed)

`docker-compose.yml` references the following upstream container images. They are
**pulled from their upstream registries at runtime by the user's Docker engine and are not
modified, bundled or redistributed** by this repository. DfNetX interacts with them as
separate processes (reading Suricata's EVE JSON output, calling the Wazuh REST API, using
DVWA as a lab target). If you ever redistribute these images or their binaries, you take on
their license obligations, including providing the corresponding source for GPL software.

| Component | Image referenced | License | Upstream |
|---|---|---|---|
| Suricata IDS | `jasonish/suricata:latest` | GPL-2.0 (image build scripts: MIT) | https://github.com/OISF/suricata/blob/master/LICENSE ; https://github.com/jasonish/docker-suricata |
| Wazuh manager | `wazuh/wazuh-manager:4.7.5` | GPL-2.0 (with OpenSSL linking exception) | https://github.com/wazuh/wazuh/blob/main/LICENSE |
| DVWA (Damn Vulnerable Web Application) | `ghcr.io/digininja/dvwa:latest` | GPL-3.0 | https://github.com/digininja/DVWA |
| MySQL server (DVWA backend) | `mysql:5.7` | GPL-2.0 | https://hub.docker.com/_/mysql |
| nginx (dashboard) | `nginx:alpine` | BSD-2-Clause | https://nginx.org/LICENSE |

Services that are commented out in `docker-compose.yml` (Prometheus, Grafana,
Elasticsearch/Kibana 7.17.9, Zeek) are not used and their licenses have not been assessed.
Note that Elasticsearch/Kibana 7.11+ are not distributed under an OSI-approved license.

The Suricata rules in `suricata/rules/` are original to this project (SIDs in the local
range 1000000-1999999; see `suricata/SID_MAPPING.md`). No Emerging Threats or Snort GPL
rule files are included. The Wazuh name is used descriptively only.

## 3. Front-end assets

| Component | How it is used | License | Upstream |
|---|---|---|---|
| Chart.js | Loaded from the jsDelivr CDN by `dashboard/index.html`; no copy is vendored in this repository | MIT | https://github.com/chartjs/Chart.js/blob/master/LICENSE.md |

## 4. MITRE ATT&CK®

DfNetX embeds MITRE ATT&CK® technique identifiers, technique and tactic names, and short
technique descriptions derived from ATT&CK, in:

- `dfnetx_core/prediction_engine/data/mitre_technique_map.json`
- `dfnetx_core/prediction_engine/data/markov_transitions.json` (tactic names; the transition
  weights are DfNetX's own)
- `dfnetx_core/knowledge/attack_library/entries/*.json`
- `dfnetx_core/knowledge/mitre/`, `dfnetx_core/enrichment/mitre_mapper.py`
- `mitre_tactic` / `mitre_technique` metadata in `suricata/rules/*.rules`

Use of ATT&CK is subject to MITRE's Terms of Use
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/), reproduced here:

> **LICENSE**
>
> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to
> use ATT&CK® for research, development, and commercial purposes. Any copy you make for such
> purposes is authorized provided that you reproduce MITRE's copyright designation and this
> license in any such copy.
>
> "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission
> of The MITRE Corporation."
>
> **DISCLAIMERS**
>
> MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and
> behaviors documented as part of its adversary model and framework of techniques. Using the
> information contained within ATT&CK to address or cover full categories of techniques will
> not guarantee full defensive coverage as there may be undisclosed techniques or variations
> on existing techniques not documented by ATT&CK.
>
> ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE
> CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE
> CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES,
> EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION
> THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS
> FOR A PARTICULAR PURPOSE.

MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation. DfNetX is not
affiliated with, sponsored by, or endorsed by The MITRE Corporation.

Threat-actor names that appear in the attack library (for example APT28, APT29, FIN7,
Lazarus, Conti) and their technique associations are DfNetX's own annotations, not
statements by MITRE.

## 5. Third-party threat-intelligence and AI services

DfNetX ships **no API keys** and bundles **no data** from these services. Connectors call
them live with keys the operator supplies. Each service's own terms apply; several free
tiers are limited to non-commercial use (see README, "Responsible use").

| Service | Connector | Terms |
|---|---|---|
| VirusTotal | `dfnetx_core/connector_framework/connectors/virustotal.py` | https://docs.virustotal.com/docs/difference-public-private |
| AbuseIPDB | `dfnetx_core/connector_framework/connectors/abuseipdb.py` | https://www.abuseipdb.com/legal |
| Shodan | `dfnetx_core/connector_framework/connectors/shodan.py` | https://static.shodan.io/legal/terms.html |
| ip-api.com | `dfnetx_core/connector_framework/connectors/geoip.py` | https://ip-api.com/docs/legal |
| OpenAI | `dfnetx_core/ai_layer/provider.py` | https://openai.com/policies/services-agreement/ |
| Google Gemini API | `dfnetx_core/ai_layer/provider.py` | https://ai.google.dev/gemini-api/terms |
