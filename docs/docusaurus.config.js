// @ts-check

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Defakto Temporal",
  tagline: "Configure and migrate to the Defakto Temporal server image",

  headTags: [
    {
      tagName: "link",
      attributes: {
        rel: "icon",
        href: "/temporal/img/defakto-icon-light-mode.png",
        media: "(prefers-color-scheme: light)",
      },
    },
    {
      tagName: "link",
      attributes: {
        rel: "icon",
        href: "/temporal/img/defakto-icon-dark-mode.png",
        media: "(prefers-color-scheme: dark)",
      },
    },
  ],

  // Served from GitHub Pages at https://defakto-security.github.io/temporal/
  url: "https://defakto-security.github.io",
  baseUrl: "/temporal/",
  organizationName: "defakto-security",
  projectName: "temporal",

  onBrokenLinks: "throw",

  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },

  markdown: {
    hooks: {
      onBrokenMarkdownLinks: "throw",
      onBrokenMarkdownImages: "throw",
    },
  },

  plugins: [
    ["@signalwire/docusaurus-plugin-llms-txt", { content: { enableLlmsFullTxt: true, relativePaths: false } }],
  ],

  presets: [
    [
      "classic",
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          routeBasePath: "/",
          sidebarPath: require.resolve("./sidebars.js"),
          editUrl: "https://github.com/defakto-security/temporal/tree/main/docs/",
        },
        blog: false,
        theme: {
          customCss: "./src/css/custom.css",
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      navbar: {
        logo: {
          alt: "Defakto Temporal",
          src: "img/defakto-documentation-logo-light-mode.png",
          srcDark: "img/defakto-documentation-logo-dark-mode.png",
        },
        items: [
          {
            href: "https://github.com/defakto-security/temporal",
            label: "GitHub",
            position: "right",
          },
        ],
      },
      footer: {
        style: "dark",
        copyright: `Copyright © ${new Date().getFullYear()} <a href="https://defakto.security" target="_blank" rel="noopener noreferrer">Defakto Security</a>. Released under the <a href="https://github.com/defakto-security/temporal/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">MIT License</a>.`,
      },
    }),
};

module.exports = config;
