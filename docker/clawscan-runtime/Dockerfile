ARG SHFMT_VERSION=v3.14.1
FROM golang:1.27.3@sha256:6f1acc898d064a4e9d5773ee574a9af6a9b786306939ac14d7fd806bf62046db AS bash-parser
ARG SHFMT_VERSION
RUN CGO_ENABLED=0 GOBIN=/out go install "mvdan.cc/sh/v3/cmd/shfmt@${SHFMT_VERSION}"

FROM python:3.12-slim@sha256:12316debbfb86890f6b2d825820612741ba527ad5a44e3902759141d572bfe8f
ARG SHFMT_VERSION

ARG SKILLSPECTOR_REF=c323ad4c43e3c8f2de051572cc25b2711d11e648
ARG AIG_SKILL_SCAN_REF=a5c5a72c2e5b88fc6e5b27e0c86110943c4d350b
ARG AIG_MCP_SCAN_VERSION=0.2.0
ARG CISCO_AI_SKILL_SCANNER_VERSION=2.2.0
ARG SNYK_AGENT_SCAN_VERSION=0.6.8
ARG CLAUDE_CODE_VERSION=2.1.309
ARG OPENAI_CODEX_VERSION=0.164.0
ARG AGENTVERUS_SCANNER_VERSION=0.8.1
ARG SOCKET_CLI_VERSION=1.4.2

# Preserve the existing runtime ceilings; the upstream package remains configurable.
ENV SKILLSPECTOR_BUILD_REVISION=$SKILLSPECTOR_REF \
    SKILLSPECTOR_TP4_MAX_BATCHES=64 \
    SKILLSPECTOR_TP4_BOUNDED_APPLICABILITY=1 \
    SKILLSPECTOR_MAX_WORKFLOW_SECONDS=600

ENV PATH="/root/.local/bin:${PATH}" \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

COPY patches/ /tmp/clawscan-patches/
COPY tests/ /tmp/clawscan-adapter-tests/
# The ClawHub profile's Decisions API judge is a stdlib-only Python command.
COPY judges/ /opt/clawscan/judges/
COPY patches/aig-mcp-static-tools.patch patches/aig-mcp-responses.patch /tmp/clawscan-aig-mcp/patches/
COPY tests/test_aig_mcp_static_tools.py tests/test_aig_mcp_entry_network.py tests/test_aig_mcp_reliability.py tests/test_aig_mcp_responses.py tests/test_aig_responses.py /tmp/clawscan-aig-mcp/tests/
COPY --from=bash-parser /out/shfmt /usr/local/bin/shfmt
RUN test "$(shfmt --version)" = "$SHFMT_VERSION"

# Exact upstream pins fail closed if a transport patch stops applying.
RUN git init /tmp/skillspector \
    && git -C /tmp/skillspector remote add origin https://github.com/NVIDIA/skillspector.git \
    && git -C /tmp/skillspector fetch --depth 1 origin "$SKILLSPECTOR_REF" \
    && git -C /tmp/skillspector checkout --detach FETCH_HEAD \
    && git -C /tmp/skillspector apply --check /tmp/clawscan-patches/skillspector-responses.patch \
    && git -C /tmp/skillspector apply /tmp/clawscan-patches/skillspector-responses.patch \
    && git init /tmp/aig \
    && git -C /tmp/aig remote add origin https://github.com/Tencent/AI-Infra-Guard.git \
    && git -C /tmp/aig fetch --depth 1 origin "$AIG_SKILL_SCAN_REF" \
    && git -C /tmp/aig checkout --detach FETCH_HEAD \
    && git -C /tmp/aig apply --check /tmp/clawscan-patches/aig-responses.patch \
    && git -C /tmp/aig apply /tmp/clawscan-patches/aig-responses.patch

RUN python -m pip install --no-cache-dir --upgrade pip uv \
    && python -m pip install --no-cache-dir /tmp/skillspector pytest \
      "cisco-ai-skill-scanner==$CISCO_AI_SKILL_SCANNER_VERSION" \
    && python -m pytest -q /tmp/clawscan-adapter-tests/test_skillspector_responses.py /tmp/clawscan-adapter-tests/test_skillspector_input_budget.py /tmp/clawscan-adapter-tests/test_skillspector_applicability.py /tmp/clawscan-adapter-tests/test_skillspector_accounting.py /tmp/clawscan-adapter-tests/test_skillspector_reference_budget.py /tmp/clawscan-adapter-tests/test_skillspector_frontmatter_json.py /tmp/clawscan-adapter-tests/test_skillspector_osv_evidence.py /tmp/clawscan-adapter-tests/test_skillspector_pdf.py /tmp/clawscan-adapter-tests/test_skillspector_passive_wave.py /tmp/clawscan-adapter-tests/test_skillspector_markdown_containers.py /tmp/clawscan-adapter-tests/test_skillspector_markdown_prose_composition.py /tmp/clawscan-adapter-tests/test_skillspector_inline_json_ownership.py /tmp/clawscan-adapter-tests/test_skillspector_semantic_packets.py /tmp/clawscan-adapter-tests/test_skillspector_meta_packets.py /tmp/clawscan-adapter-tests/test_skillspector_security_view_cache.py /tmp/clawscan-adapter-tests/test_skillspector_ledger_capacity.py /tmp/clawscan-adapter-tests/test_skillspector_table_markers.py /tmp/clawscan-adapter-tests/test_skillspector_fence_boundaries.py /tmp/clawscan-adapter-tests/test_skillspector_csv_markers.py /tmp/clawscan-adapter-tests/test_skillspector_packed_views.py /tmp/clawscan-adapter-tests/test_skillspector_lazy_closers.py /tmp/clawscan-adapter-tests/test_skillspector_bounded_packing.py /tmp/clawscan-adapter-tests/test_skillspector_shell_source.py /tmp/clawscan-adapter-tests/test_skillspector_shell_fence_quotes.py /tmp/clawscan-adapter-tests/test_skillspector_shell_fence_context.py /tmp/clawscan-adapter-tests/test_skillspector_shell_fallback_frontier.py /tmp/clawscan-adapter-tests/test_skillspector_markdown_shell_scope.py /tmp/clawscan-adapter-tests/test_skillspector_shell_dollar_quotes.py /tmp/clawscan-adapter-tests/test_skillspector_shell_trap_quote_receipts.py /tmp/clawscan-adapter-tests/test_skillspector_destructive_quoted_operand_boundaries.py /tmp/clawscan-adapter-tests/test_skillspector_fragment_quote_ownership.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_ownership.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_parenthesized_capabilities.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_json_formatting.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_diagnostic_values.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_native_calls.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_implicit_dispatch.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_coercion.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_type_budget.py /tmp/clawscan-adapter-tests/test_skillspector_lazy_workflow_imports.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_identity_effects.py /tmp/clawscan-adapter-tests/test_skillspector_javascript_validator_values.py \
    && chmod 0755 /opt/clawscan/judges/clawscan_decisions_judge.py \
    && ln -sf /opt/clawscan/judges/clawscan_decisions_judge.py /usr/local/bin/clawscan-decisions-judge \
    && CLAWSCAN_DECISIONS_JUDGE=/opt/clawscan/judges/clawscan_decisions_judge.py python -m pytest -q /tmp/clawscan-adapter-tests/test_decisions_judge.py \
    && uv tool install /tmp/aig/skill-scan --with pytest \
    && /root/.local/share/uv/tools/aig-skill-scan/bin/python -m pytest -q /tmp/clawscan-adapter-tests/test_aig_responses.py \
    && uv tool install "snyk-agent-scan==$SNYK_AGENT_SCAN_VERSION" \
    && ln -sf /root/.local/bin/snyk-agent-scan /usr/local/bin/snyk-agent-scan \
    && rm -rf /tmp/skillspector /tmp/aig /tmp/clawscan-patches /tmp/clawscan-adapter-tests

RUN ln -sf /root/.local/bin/aig-skill-scan /usr/local/bin/aig-skill-scan

# The plugin-only aig-mcp scanner uses the validated PyPI release in its own
# tool environment. Its static audit reads untrusted plugin code, so the patch
# never registers the shell, allow-lists confined read-only tools, refuses
# model-chosen MCP destinations, adds bounded chunk/search reads for large
# files, and fails the audit when its final report is unusable. The build fails closed if the patch stops applying, the tool set
# changes, or a real CLI audit with injected remote MCP calls reaches a
# loopback canary. The CLI writes logs/ into its
# working directory, so the checks run from a scratch directory.
RUN uv tool install "aig-mcp-scan==$AIG_MCP_SCAN_VERSION" --with pytest \
    && site=$(/root/.local/share/uv/tools/aig-mcp-scan/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])') \
    && git -C "$site" apply --check /tmp/clawscan-aig-mcp/patches/aig-mcp-static-tools.patch \
    && git -C "$site" apply /tmp/clawscan-aig-mcp/patches/aig-mcp-static-tools.patch \
    && git -C "$site" apply --check /tmp/clawscan-aig-mcp/patches/aig-mcp-responses.patch \
    && git -C "$site" apply /tmp/clawscan-aig-mcp/patches/aig-mcp-responses.patch \
    && mkdir -p /tmp/aig-mcp-check && cd /tmp/aig-mcp-check \
    && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 /root/.local/share/uv/tools/aig-mcp-scan/bin/python -m pytest -q -p no:cacheprovider /tmp/clawscan-aig-mcp/tests/test_aig_mcp_static_tools.py /tmp/clawscan-aig-mcp/tests/test_aig_mcp_entry_network.py /tmp/clawscan-aig-mcp/tests/test_aig_mcp_reliability.py /tmp/clawscan-aig-mcp/tests/test_aig_mcp_responses.py \
    && ln -sf /root/.local/bin/aig-mcp-scan /usr/local/bin/aig-mcp-scan \
    && aig-mcp-scan --help >/dev/null \
    && cd / && rm -rf /tmp/aig-mcp-check /tmp/clawscan-aig-mcp

RUN npm install -g \
      "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
      "@openai/codex@${OPENAI_CODEX_VERSION}" \
      "agentverus-scanner@${AGENTVERUS_SCANNER_VERSION}" \
      "socket@${SOCKET_CLI_VERSION}"

WORKDIR /workspace
