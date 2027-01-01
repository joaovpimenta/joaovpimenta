---
managed_by: development-hq-governance
policy_version: 1.0.0
reminder: "Revise as regras de qualidade, cobertura, complexidade e segurança deste repositório (.qlty/qlty.toml, .github/workflows/* e Actions Variables QLTY_*) antes de propor alterações ou abrir PRs."
---

# Repository Agent Guidelines

<!-- development-hq:start -->
## Governança & Qualidade (Development HQ)

Antes de implementar ou abrir Pull Requests neste repositório, verifique sempre as regras locais de qualidade e CI (`.qlty/qlty.toml`, `.github/workflows/*` e variáveis `QLTY_*` do projeto):

1. **Testes e Cobertura:**
   - Com cobertura obrigatória, os padrões são **90% de cobertura geral** e **90% nas linhas novas do diff**. Os valores efetivos vêm de `QLTY_MIN_COVERAGE_TOTAL` e `QLTY_MIN_COVERAGE_DIFF` do repositório que chama o workflow.
   - Toda correção de bug ou nova funcionalidade deve incluir testes automatizados executáveis pela suíte nativa da stack.
   - Nunca desabilite ou ignore testes para fazer o CI passar.
2. **Complexidade e Manutenibilidade:**
   - Mantenha a complexidade ciclomática dentro do limite do projeto (`QLTY_MAX_CYCLOMATIC`, padrão `<= 10`) e evite aninhamento profundo, duplicação de código e funções monolíticas.
   - Quando o repositório usar Qlty CLI, valide localmente antes do push com `QLTY_TELEMETRY=off qlty check` (e `qlty smells` / `qlty metrics`).
3. **Segurança e Supply-Chain:**
   - **Zero segredos** no código, nos logs, nas fixtures e no histórico. **Qualquer achado do Gitleaks deve bloquear o merge**, inclusive em `report-only` ou com o plugin marcado como informativo.
   - Não reduza permissões/travas de segurança, não afrouxe regras de CI/workflows e não adicione serviços pagos ou telemetria.
   - GitHub Actions devem ser pinadas por SHA completo.
4. **Issues e Pull Requests:**
   - Preencha `Type` (exatamente 1) e `Areas` (1 ou mais) conforme a taxonomia canônica (`type:*`, `area:*`).
   - Mantenha PRs focados, com resumo claro do impacto e dos testes executados.

O perfil `shell-static` desativa por padrão a cobertura, as métricas e o limite ciclomático. Em `report-only`, os demais achados são informativos e erros de configuração ou execução reprovam a verificação. O bloqueio de segredos no merge depende do scanner ativo, de uma versão do avaliador que aplique essa regra e da verificação obrigatória na branch de destino.

**Alcance da mudança (blast radius)** — o impacto inclui os consumidores do trecho alterado e o comportamento que pode mudar para cada um. Por exemplo, uma regra compartilhada pode bloquear os PRs dos projetos que a usam. Reverter o código pode exigir uma etapa separada para recuperar dados ou artefatos já distribuídos.
<!-- development-hq:end -->

## Control Plane Specific Notes (`joaovpimenta/joaovpimenta`)

- Este repositório é **público** e atua como control plane: nunca registre nomes de repositórios privados, tokens ou corpos de respostas da API em logs ou arquivos versionados.
- Após qualquer alteração em `scripts/` ou `.github/workflows/`, valide com:
  - `node --test scripts/quality-gate.test.mjs scripts/governance-policy.test.mjs`
  - `actionlint` em todos os workflows e templates.
- Os padrões ficam em `governance/quality-defaults.json`. A função `reconcileAgentsMd`, em `scripts/governance-policy.mjs`, aplica o modelo `governance/defaults/AGENTS.md`. As edições do modelo chegam aos consumidores na sincronização. Esta seção afeta apenas o controlador.
- Com um par válido de marcadores, a simulação preserva o corpo fora do bloco. Um arquivo gerenciado sem esse par é substituído por inteiro. Em ambos os casos, uma segunda passagem com o mesmo modelo produz o mesmo texto. Reverter o modelo altera a próxima sincronização. PRs já integrados nos consumidores têm histórico próprio.
