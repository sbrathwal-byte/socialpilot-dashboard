# SocialPilot AI — design brief

- **Design read:** A confident creator cockpit for independent creators and small teams who want their videos to become well-planned, platform-ready posts.
- **Concept spine:** The publishing control room: one upload is the source, platform-specific outputs and a clear publishing calendar are the instruments.
- **Delivery tier:** editorial — bespoke dashboard chrome, typography, precise interaction affordances, modest micro-motion only.
- **Animation mode:** non-animated — user explicitly selected non-animated in the design approval.
- **Locked palette:** Ink `#171923`, elevated slate `#20232E`, surface `#282B36`, line `#373A47`, muted `#9699AA`, text `#F3F3F7`, lilac `#A99BE8`, soft coral `#E8A5B8`, mint `#A8D8C0`. Muted lilac is a controlled accent rather than a glow; surfaces retain high contrast.
- **Locked type:** Manrope for interface text, Space Grotesk for display and KPI typography; sans-serif throughout for clarity at dashboard density.
- **Section plan:** App shell with persistent side navigation; overview dashboard with KPI strip and publishing queue; create workspace with upload and content studio; calendar with month/week view; integrations status page; settings-style integration connection cards.
- **Asset plan:** Launch OG cover, compact monogram/favicon, custom lightweight interface iconography, editorial platform tile visuals. Product interface primarily uses live HTML/CSS components, not screenshot art.
- **CTA inventory:** New post (primary lilac), Upload video (outlined), Generate draft (subdued highlighted), Schedule post (lilac), Connect account (outlined platform-specific), navigation (quiet active state), queue filters (segmented).
- **Functional scope:** Client-side file selection and browser metadata reading; format-routing suggestion; editable caption and hashtags; post queue management; calendar navigation; integration setup/status affordances. Actual LLM generation, durable user accounts/storage and Instagram/YouTube publishing APIs require provider credentials and backend setup and are represented transparently as setup-needed, not falsely connected.
