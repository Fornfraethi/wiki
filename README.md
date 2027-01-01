 # 🌳 Fornfraethi

Your knowledge. Your pages. Your world.

Fornfraethi is a personal wiki maker that lets you create, organise and publish your own wikis.

Use it locally without creating an account, keep your private work in an encrypted browser vault, and publish only the pages you choose when you’re ready.

 # Website: https://fornfraethi.github.io/wiki/
 # Repository: https://github.com/Fornfraethi/wiki

⸻

 # ✨ Features

- No account required for local editing. Open Fornfraethi and start creating.
- Encrypted local vault. Your locally stored wiki data is protected using browser cryptography.
- Multiple pages. Build your own interconnected collection of knowledge.
- Images. Add images to your pages and keep them in your local vault.
- Selective publishing. Choose exactly which pages you want to publish.
- Personal publishing accounts. Register an account when you want to publish and manage your own wikis.
- Administrator controls. The Fornfraethi administrator can manage published wikis.
- Custom appearance. A dark-blue, pixel-inspired interface featuring OS Pixel Sans.

 # 🚀 Getting started

1. Visit https://fornfraethi.github.io/wiki/.
2. Open the editor.
3. Create your pages and add your content.
4. Save your work in your encrypted local vault.
5. When you’re ready to publish, create an account or log in.
6. Select the pages you want to make public.
7. Publish your wiki!

You do not need an account just to use the editor locally.

 # 🔐 Privacy and publishing

Fornfraethi is designed to give you control over what you publish.

- Your local vault is encrypted using Web Crypto.
- Publishing is an explicit action.
- Only selected pages and the resources they need are included in a publication.
- Your vault password and publishing account password are not included in published wiki content.
- Unselected private pages are not included.
- Published wiki pages are publicly accessible.
- Your local vault is not automatically synchronised between devices.

 # Important: Publishing a page makes its published content available to other people. Check your selections before publishing.

 # 🛠️ Technology

Fornfraethi uses technologies including:

- HTML, CSS and JavaScript
- Web Crypto API
- IndexedDB
- Cloudflare Workers
- Cloudflare D1
- GitHub Pages

 # Backend & Publishing

Fornfraethi uses a Cloudflare Worker to handle online publishing and account authentication.

- Worker source code: publisher-worker.js - syncs with GitHub automatically
- **Live Worker endpoint:** https://fornfraethi.stormy-swansong-unspoken475.workers.dev
- Main application: https://fornfraethi.github.io/wiki/
- Published wikis: https://fornfraethi.github.io/wiki/public/

The Worker communicates with GitHub to publish wiki content and uses Cloudflare D1 for account-related data.

Deployment and secrets

The Worker source is provided for transparency and inspection. Its deployment configuration and secret values are managed privately through Cloudflare.

Required Worker bindings and secrets include:

* GITHUB_TOKEN — used for authorised GitHub API access.
* ADMIN_SETUP_TOKEN — used for the initial administrator setup.
* DB — the Cloudflare D1 database binding.

Never publish actual secret values or tokens.

 # 📜 Licensing

Fornfraethi’s original software is licensed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only).

This is a free and open-source software licence that allows people to use, study, modify and redistribute the covered software under its terms.

Third-party components retain their original licences. See THIRD_PARTY_NOTICES.md for acknowledgements and licence information.

User-created wiki content is separate from the software licence and is not automatically placed under AGPL.

 # 🙌 Credits

 # - Teddy Wiki / Crystal World Project — inspiration and upstream code.
 # - Linternet User — creator of OS Pixel Sans, used under the SIL Open Font License.
 # - Contributors — everyone who helps improve Fornfraethi.
 # - AI-assisted development — AI tools have assisted with development.

 # Please see THIRD_PARTY_NOTICES.md for further details.

 # 🧭 Project philosophy

Fornfraethi aims to make personal wiki creation accessible:

- Creating and editing locally should not require an account.
- Publishing should be optional.
- Users should decide what they share.
- The software should remain open to inspection and improvement.

 # 🚧 Project status

Fornfraethi is actively evolving. Features, security and publishing infrastructure may change as development continues.

The project has not yet undergone a comprehensive independent security audit.

⸻

Fornfraethi — build your own world of knowledge.
