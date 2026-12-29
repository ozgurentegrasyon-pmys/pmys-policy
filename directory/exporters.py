import io
from ldif import LDIFWriter
from xml.sax.saxutils import escape
from pathlib import Path
import reportlab
from django.conf import settings
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
import os


def generate_ldif(data, kind, schema_type):
    output = io.StringIO()
    writer = LDIFWriter(output)

    def record(entry, **attributes):
        attrs = {}
        for key, value in attributes.items():
            values = value if isinstance(value, list) else [value]
            encoded = [str(v).encode("utf-8") for v in values if v is not None and v != ""]
            if encoded:
                attrs[key] = encoded
        writer.unparse(entry["dn"], attrs)

    def user(row):
        fields = {
            key: row.get(key)
            for key in (
                "uid",
                "givenName",
                "sn",
                "mail",
                "uidNumber",
                "gidNumber",
                "homeDirectory",
                "loginShell",
            )
        }
        name = " ".join(filter(None, [row.get("givenName"), row.get("sn")]))
        record(
            row,
            objectClass=["top", "inetOrgPerson", "posixAccount", "shadowAccount"],
            cn=name or row["uid"],
            telephoneNumber=row.get("phone"),
            shadowExpire=-1 if row.get("isActive", True) else 1,
            **fields,
        )

    def group(row):
        classes = row.get("groupClasses")
        if not classes:
            classes = ["groupOfNames", "posixGroup"] if schema_type == "both" else [schema_type]
        record(
            row,
            objectClass=["top", *classes],
            cn=row["name"],
            description=row.get("description"),
            member=row.get("members"),
            memberUid=row.get("memberUids"),
            gidNumber=row.get("gidNumber"),
        )

    def organization(row):
        record(
            row,
            objectClass=["top", "organizationalUnit"],
            ou=row["name"],
            description=row.get("description"),
        )
        for entry in row.get("groups", []):
            group(entry)
        for entry in row.get("users", []):
            user(entry)

    if kind == "domain":
        for entry in data.get("organizations", []):
            organization(entry)
    elif kind == "organization":
        organization(data)
    elif kind == "group":
        group(data["group"])
    elif kind == "user":
        user(data["user"])
    else:
        raise ValueError("Geçersiz dışa aktarma kapsamı.")
    return output.getvalue()


def _setup_pdf_doc(buffer):
    ttfont_candidates = [
        os.path.join(settings.BASE_DIR, "static", "fonts", "DejaVuSans.ttf"),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        str(Path(reportlab.__file__).resolve().parent / "fonts" / "Vera.ttf"),
    ]
    registered_font_name = None
    for path in ttfont_candidates:
        try:
            if os.path.exists(path):
                pdfmetrics.registerFont(TTFont("DejaVuSans", path))
                registered_font_name = "DejaVuSans"
                break
        except Exception:
            registered_font_name = None
    if not registered_font_name:
        try:
            pdfmetrics.registerFont(
                TTFont("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
            )
            registered_font_name = "DejaVuSans"
        except Exception:
            registered_font_name = None
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=inch, leftMargin=inch, topMargin=inch, bottomMargin=inch
    )
    styles = getSampleStyleSheet()

    def ensure_style(name, **kwargs):
        try:
            if name in styles:
                st = styles[name]
                for k, v in kwargs.items():
                    setattr(st, k, v)
            else:
                styles.add(ParagraphStyle(name=name, **kwargs))
        except Exception:
            try:
                styles.add(ParagraphStyle(name=name, **kwargs))
            except Exception:
                pass

    base_font = registered_font_name or "Helvetica"
    ensure_style("Title", fontName=base_font, fontSize=18, alignment=TA_CENTER, spaceAfter=20)
    ensure_style(
        "Heading1",
        fontName=base_font,
        fontSize=14,
        alignment=TA_LEFT,
        spaceAfter=12,
        spaceBefore=10,
    )
    ensure_style(
        "Heading2",
        fontName=base_font,
        fontSize=12,
        alignment=TA_LEFT,
        spaceAfter=8,
        spaceBefore=8,
        leftIndent=10,
    )
    ensure_style(
        "Body", fontName=base_font, fontSize=10, alignment=TA_LEFT, leading=12, leftIndent=10
    )
    ensure_style(
        "Code",
        fontName=base_font,
        fontSize=9,
        alignment=TA_LEFT,
        leading=11,
        leftIndent=20,
        spaceAfter=2,
    )
    return (doc, styles)


def _pdf_text(value):
    return escape(str(value)) if value is not None else "—"


def _user_to_pdf_flow(user_data, styles):
    flow = []
    if not user_data:
        return flow
    flow.append(Paragraph(f"Kullanıcı: {_pdf_text(user_data.get('uid'))}", styles["Heading2"]))
    details = [
        f"<b>DN:</b> {_pdf_text(user_data.get('dn'))}",
        f"<b>İsim:</b> {_pdf_text(user_data.get('givenName'))} {_pdf_text(user_data.get('sn'))}",
        f"<b>E-posta:</b> {_pdf_text(user_data.get('mail') or '-')}",
        f"<b>Telefon:</b> {_pdf_text(user_data.get('phone') or '-')}",
        f"<b>uidNumber:</b> {_pdf_text(user_data.get('uidNumber'))}",
        f"<b>gidNumber:</b> {_pdf_text(user_data.get('gidNumber'))}",
        f"<b>Ev Dizini:</b> {_pdf_text(user_data.get('homeDirectory'))}",
        f"<b>Durum:</b> {('Aktif' if user_data.get('isActive') else 'Pasif')}",
        f"<b>Gruplar (Bilgi):</b> {_pdf_text(', '.join(user_data.get('groups', [])) or '-')}",
    ]
    for detail in details:
        flow.append(Paragraph(detail, styles["Body"]))
    flow.append(Spacer(1, 12))
    return flow


def _group_to_pdf_flow(group_data, styles, users_list=None):
    flow = []
    if not group_data:
        return flow
    flow.append(Paragraph(f"Grup: {_pdf_text(group_data.get('name'))}", styles["Heading2"]))
    details = [
        f"<b>DN:</b> {_pdf_text(group_data.get('dn'))}",
        f"<b>Açıklama:</b> {_pdf_text(group_data.get('description') or '-')}",
    ]
    for detail in details:
        flow.append(Paragraph(detail, styles["Body"]))
    if users_list is not None:
        member_dns = group_data.get("members", [])
        member_uids = group_data.get("memberUids", [])
        members = [u for u in users_list if u["dn"] in member_dns or u["uid"] in member_uids]
        flow.append(Paragraph(f"<b>Üyeler ({len(members)}):</b>", styles["Body"]))
        for user in members:
            flow.append(
                Paragraph(
                    f"- {_pdf_text(user['uid'])} ({_pdf_text(user['givenName'])} {_pdf_text(user['sn'])})",
                    styles["Code"],
                )
            )
    else:
        flow.append(
            Paragraph(f"<b>Üye DN'leri ({len(group_data.get('members', []))}):</b>", styles["Body"])
        )
        for dn in group_data.get("members", []):
            flow.append(Paragraph(_pdf_text(dn), styles["Code"]))
    flow.append(Spacer(1, 12))
    return flow


def _org_to_pdf_flow(org_data, styles):
    flow = []
    if not org_data:
        return flow
    flow.append(Paragraph(f"Organizasyon: {_pdf_text(org_data.get('name'))}", styles["Heading1"]))
    flow.append(Paragraph(f"<b>DN:</b> {_pdf_text(org_data.get('dn'))}", styles["Body"]))
    flow.append(
        Paragraph(
            f"<b>Açıklama:</b> {_pdf_text(org_data.get('description') or '-')}", styles["Body"]
        )
    )
    flow.append(Spacer(1, 20))
    users = org_data.get("users", [])
    groups = org_data.get("groups", [])
    flow.append(Paragraph(f"Gruplar ({len(groups)})", styles["Heading1"]))
    for group in groups:
        flow.extend(_group_to_pdf_flow(group, styles, users_list=users))
    flow.append(Paragraph(f"Kullanıcılar ({len(users)})", styles["Heading1"]))
    for user in users:
        flow.extend(_user_to_pdf_flow(user, styles))
    return flow


def generate_pdf(data, kind):
    buffer = io.BytesIO()
    doc, styles = _setup_pdf_doc(buffer)
    flow = []
    if kind == "domain":
        flow.append(Paragraph(f"LDAP etki alanı: {_pdf_text(data.get('domain'))}", styles["Title"]))
        for org in data.get("organizations", []):
            flow.extend(_org_to_pdf_flow(org, styles))
            flow.append(PageBreak())
    elif kind == "organization":
        flow.append(Paragraph("LDAP kuruluş raporu", styles["Title"]))
        flow.extend(_org_to_pdf_flow(data, styles))
    elif kind == "group":
        flow.append(Paragraph("LDAP grup raporu", styles["Title"]))
        flow.extend(_group_to_pdf_flow(data.get("group"), styles))
    elif kind == "user":
        flow.append(Paragraph("LDAP kullanıcı raporu", styles["Title"]))
        flow.extend(_user_to_pdf_flow(data.get("user"), styles))
    else:
        flow.append(
            Paragraph(f"Desteklenmeyen dışa aktarma türü: {_pdf_text(kind)}", styles["Title"])
        )
    doc.build(flow)
    buffer.seek(0)
    return buffer
