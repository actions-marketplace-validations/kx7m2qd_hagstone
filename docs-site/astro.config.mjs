// @ts-check
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';

// Served under /docs next to the marketing site (../site). Links inside the content use /docs/... paths.
export default defineConfig({
	// Public address; a custom domain replaces it here. Used for the sitemap and canonical links.
	site: 'https://hagstone.vercel.app',
	base: '/docs',
	trailingSlash: 'always',
	integrations: [
		starlight({
			title: 'Hagstone',
			description:
				'Documentation for Hagstone, the local-first application security scanner: install, scan, CI, baselines, coding agents and every rule.',
			logo: { dark: './src/assets/mark.svg', light: './src/assets/mark-light.svg' },
			favicon: '/favicon.svg',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/kx7m2qd/hagstone' }],
			editLink: { baseUrl: 'https://github.com/kx7m2qd/hagstone/edit/main/docs-site/' },
			lastUpdated: true,
			customCss: ['./src/styles/theme.css'],
			head: [
				// Self-hosted with the marketing site (site/fonts, served at /fonts): no third-party requests.
				// `astro dev` alone doesn't serve /fonts and falls back to system fonts; preview the combined
				// build (scripts/build-web.mjs) to see them.
				{ tag: 'link', attrs: { rel: 'stylesheet', href: '/fonts/fonts.css' } },
			],
			sidebar: [
				{
					label: 'Getting started',
					items: [
						'getting-started/introduction',
						'getting-started/installation',
						'getting-started/first-scan',
						'getting-started/ci',
					],
				},
				{
					label: 'Guides',
					items: [
						'guides/github-action',
						'guides/existing-codebase',
						'guides/suppressing-findings',
						'guides/pre-commit-hook',
						'guides/coding-agents',
						'guides/dependencies',
						'guides/supply-chain',
						'guides/infrastructure-as-code',
						'guides/containers',
						'guides/sbom-and-licenses',
						'guides/ignoring-paths',
						'guides/offline',
					],
				},
				{
					label: 'Concepts',
					items: [
						'concepts/how-it-works',
						'concepts/what-leaves-your-machine',
						'concepts/severity-and-noise',
						'concepts/engines',
						'concepts/accuracy',
					],
				},
				{
					label: 'Reference',
					items: [
						'reference/cli',
						'reference/configuration',
						'reference/baseline-file',
						'reference/output-formats',
						{ label: 'Rule catalogue', link: '/reference/rules/' },
						'reference/engine-versions',
						'reference/help',
					],
				},
				{
					label: 'Help',
					items: ['help/troubleshooting', 'help/faq', 'help/security'],
				},
			],
		}),
	],
});
