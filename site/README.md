# Ponsonby project site

[The project page](index.html) links to guided installation and shows how
permissions affect mail, tasks and appointments. The examples use fictional
data. They do not contact a mail server, an assistant or a model provider.

## Preview and check

Open `site/index.html` in a browser, or run these commands from the repository root
and open [the local preview](http://127.0.0.1:8000/).

```sh
python3 -I -B tests/check_site.py
python3 -I -B tests/check_install_script.py
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

The [source check](../tests/check_site.py) checks the site files, links within
the page, release instructions, disclosures and common ways a page can load external resources.
When updating the version, link to the releases list so the page works
while the installer and its checksum are still being published.
Also try the page at phone and desktop widths. Use Tab to reach the examples,
the arrow keys to change the example and Enter to expand each FAQ. Check
that keyboard focus stays visible and that the page fits without sideways scrolling.

Keep the illustration and styles in the HTML. The stamp is inline SVG.
The page uses system fonts and CSS variables for ink and paper colours.
Radio buttons select the examples and native disclosures open the FAQ.
The page runs without scripts, external assets or a build tool.

## Deployment

The [Pages workflow](../.github/workflows/pages.yml) checks pull requests on
GitHub-hosted Linux. It stages only `index.html` and the
[SSH launcher](../setup/install.sh) as `install.sh`. The HTML never loads or
executes the launcher. The local HTML preview serves the page alone.
[Launcher tests](../tests/check_install_script.py) use offline releases and
a disposable terminal. The same check runs on pull requests that change
the root or setup README. It compares the command in both guides with
the command visitors can copy from the page. Pull requests do not upload
an artifact or deploy the site.

Before the first deployment, a maintainer must select **GitHub Actions**
in **Settings → Pages** and restrict the `github-pages` environment to
`main`. Changes to the site, launcher, either check or the workflow on the upstream
`main` branch trigger deployment. A maintainer can also run **Project site**
manually on that branch. Verify the deployment URL and the examples under
`/Ponsonby/` before adding the site to the repository homepage.
