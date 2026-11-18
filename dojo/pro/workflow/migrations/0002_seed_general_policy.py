"""
Seed the built-in General Mitigation Policy.

It is the default on a fresh install, as in Pro. On an instance that already has findings it is created without being
the default, so upgrading writes no policy onto any finding until an administrator chooses a default. The text is the
fork's own and is written out here so the migration does not depend on code that may change later.
"""
from django.db import migrations

TITLE = "General Mitigation Policy"
DESCRIPTION = """**Immediate Actions:**

1. **Confirm the finding**: reproduce it, or check the evidence the tool reported, before changing anything.
2. **Find where it applies**: list the systems, components and versions affected and how they are exposed.
3. **Contain it**: apply a fix, a configuration change or a compensating control.
4. **Follow the vendor**: use the supplier's advisory or patch where one exists.
5. **Write it down**: record what was done, why, and anything left open.

**Assessment Considerations:**
- How severe and how exploitable the issue is where it runs
- Controls that already reduce the exposure
- What the affected service means to the business
- Threat intelligence such as active exploitation
- How reliable the reporting tool is for this kind of issue

**Long-term Remediation:**
- Fix the cause rather than relying on a workaround
- Build the control into design, development and review
- Keep dependencies and platforms up to date
- Check again later that the fix still holds

**Stakeholders to Inform:**
- Security team
- Engineering team that owns the code
- Owner of the affected service
- Operations or infrastructure team
- Risk or compliance function, where relevant
"""


def seed(apps, schema_editor):
    policy_model = apps.get_model("pro_workflow", "MitigationPolicy")
    finding_model = apps.get_model("dojo", "Finding")
    if policy_model.objects.filter(title=TITLE).exists():
        return
    fresh_install = not finding_model.objects.exists() and not policy_model.objects.filter(is_default=True).exists()
    policy_model.objects.create(title=TITLE, description=DESCRIPTION, is_default=fresh_install)


def unseed(apps, schema_editor):
    # Nothing to undo: reversing 0001 drops the tables.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ("pro_workflow", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(seed, unseed),
    ]
