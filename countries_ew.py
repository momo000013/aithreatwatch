"""Pays : code ISO -> (English name, région, lat, lon). Région 'EU' = Europe géographique."""

COUNTRIES = {
    "CH": ("Switzerland", "EU", 46.8, 8.2), "FR": ("France", "EU", 46.6, 2.4), "DE": ("Germany", "EU", 51.1, 10.4),
    "IT": ("Italy", "EU", 42.8, 12.5), "AT": ("Austria", "EU", 47.6, 14.1), "LI": ("Liechtenstein", "EU", 47.16, 9.55),
    "GB": ("United Kingdom", "EU", 54.0, -2.5), "IE": ("Ireland", "EU", 53.2, -8.0), "ES": ("Spain", "EU", 40.2, -3.6),
    "PT": ("Portugal", "EU", 39.6, -8.0), "BE": ("Belgium", "EU", 50.6, 4.6), "NL": ("Netherlands", "EU", 52.2, 5.5),
    "LU": ("Luxembourg", "EU", 49.8, 6.1), "DK": ("Denmark", "EU", 56.0, 10.0), "SE": ("Sweden", "EU", 62.0, 15.0),
    "NO": ("Norway", "EU", 61.0, 9.0), "FI": ("Finland", "EU", 63.0, 26.0), "IS": ("Iceland", "EU", 64.9, -18.6),
    "PL": ("Poland", "EU", 52.1, 19.4), "CZ": ("Czechia", "EU", 49.8, 15.5), "SK": ("Slovakia", "EU", 48.7, 19.7),
    "HU": ("Hungary", "EU", 47.2, 19.4), "SI": ("Slovenia", "EU", 46.1, 14.8), "HR": ("Croatia", "EU", 45.1, 15.2),
    "RS": ("Serbia", "EU", 44.0, 20.9), "BA": ("Bosnia", "EU", 44.2, 17.8), "RO": ("Romania", "EU", 45.9, 25.0),
    "BG": ("Bulgaria", "EU", 42.7, 25.5), "GR": ("Greece", "EU", 39.1, 22.0), "CY": ("Cyprus", "EU", 35.1, 33.4),
    "MT": ("Malta", "EU", 35.9, 14.4), "EE": ("Estonia", "EU", 58.6, 25.0), "LV": ("Latvia", "EU", 56.9, 24.6),
    "LT": ("Lithuania", "EU", 55.2, 23.9), "UA": ("Ukraine", "EU", 49.0, 31.4), "MD": ("Moldova", "EU", 47.4, 28.4),
    "MC": ("Monaco", "EU", 43.74, 7.42), "AL": ("Albania", "EU", 41.2, 20.0), "MK": ("North Macedonia", "EU", 41.6, 21.7),
    "ME": ("Montenegro", "EU", 42.7, 19.4), "RU": ("Russia", "EU", 56.0, 38.0), "BY": ("Belarus", "EU", 53.7, 28.0),
    "AD": ("Andorra", "EU", 42.55, 1.6), "SM": ("San Marino", "EU", 43.94, 12.46), "XK": ("Kosovo", "EU", 42.6, 20.9),
    "TR": ("Türkiye", "ME", 39.0, 35.2),
    "US": ("United States", "AM", 39.5, -98.4), "CA": ("Canada", "AM", 56.1, -106.3), "MX": ("Mexico", "AM", 23.6, -102.6),
    "BR": ("Brazil", "AM", -14.2, -51.9), "AR": ("Argentina", "AM", -38.4, -63.6), "CL": ("Chile", "AM", -35.7, -71.5),
    "CO": ("Colombia", "AM", 4.6, -74.3), "PE": ("Peru", "AM", -9.2, -75.0),
    "CN": ("China", "AS", 35.9, 104.2), "JP": ("Japan", "AS", 36.2, 138.3), "KR": ("South Korea", "AS", 36.5, 127.9),
    "IN": ("India", "AS", 21.0, 78.0), "SG": ("Singapore", "AS", 1.35, 103.8), "TW": ("Taiwan", "AS", 23.7, 121.0),
    "HK": ("Hong Kong", "AS", 22.3, 114.2), "ID": ("Indonesia", "AS", -2.5, 118.0), "TH": ("Thailand", "AS", 15.9, 100.9),
    "VN": ("Vietnam", "AS", 14.1, 108.3), "MY": ("Malaysia", "AS", 4.2, 102.0), "PH": ("Philippines", "AS", 12.9, 121.8),
    "PK": ("Pakistan", "AS", 30.4, 69.3),
    "AU": ("Australia", "OC", -25.3, 133.8), "NZ": ("New Zealand", "OC", -41.0, 174.0),
    "IL": ("Israel", "ME", 31.0, 34.9), "AE": ("United Arab Emirates", "ME", 23.4, 53.8), "SA": ("Saudi Arabia", "ME", 23.9, 45.1),
    "IR": ("Iran", "ME", 32.4, 53.7), "QA": ("Qatar", "ME", 25.3, 51.2),
    "ZA": ("South Africa", "AF", -30.6, 22.9), "NG": ("Nigeria", "AF", 9.1, 8.7), "EG": ("Egypt", "AF", 26.8, 30.8),
    "MA": ("Morocco", "AF", 31.8, -7.1), "LY": ("Libya", "AF", 26.3, 17.2), "KE": ("Kenya", "AF", -0.02, 37.9), "DZ": ("Algeria", "AF", 28.0, 1.7),
    "TN": ("Tunisia", "AF", 33.9, 9.5),
    "VE": ("Venezuela", "AM", 6.4, -66.6),
    "EC": ("Ecuador", "AM", -1.8, -78.2),
    "UY": ("Uruguay", "AM", -32.5, -55.8),
    "PY": ("Paraguay", "AM", -23.4, -58.4),
    "BO": ("Bolivia", "AM", -16.3, -63.6),
    "GT": ("Guatemala", "AM", 15.8, -90.2),
    "CR": ("Costa Rica", "AM", 9.7, -84.2),
    "PA": ("Panama", "AM", 8.5, -80.8),
    "DO": ("Dominican Republic", "AM", 18.7, -70.2),
    "CU": ("Cuba", "AM", 21.5, -77.8),
    "GH": ("Ghana", "AF", 7.9, -1.0),
    "CI": ("Ivory Coast", "AF", 7.5, -5.5),
    "SN": ("Senegal", "AF", 14.5, -14.5),
    "CM": ("Cameroon", "AF", 7.4, 12.4),
    "ET": ("Ethiopia", "AF", 9.1, 40.5),
    "TZ": ("Tanzania", "AF", -6.4, 34.9),
    "UG": ("Uganda", "AF", 1.4, 32.3),
    "RW": ("Rwanda", "AF", -1.9, 29.9),
    "AO": ("Angola", "AF", -11.2, 17.9),
    "MU": ("Mauritius", "AF", -20.3, 57.6),
    "ZM": ("Zambia", "AF", -13.1, 27.8),
    "ZW": ("Zimbabwe", "AF", -19.0, 29.2),
    "NA": ("Namibia", "AF", -22.6, 17.1),
    "BD": ("Bangladesh", "AS", 23.7, 90.4),
    "LK": ("Sri Lanka", "AS", 7.9, 80.8),
    "NP": ("Nepal", "AS", 28.4, 84.1),
    "KZ": ("Kazakhstan", "AS", 48.0, 66.9),
    "KH": ("Cambodia", "AS", 12.6, 105.0),
    "MM": ("Myanmar", "AS", 21.9, 95.9),
    "UZ": ("Uzbekistan", "AS", 41.4, 64.6),
    "GE": ("Georgia", "AS", 42.3, 43.4),
    "SY": ("Syria", "ME", 34.8, 39.0),
    "LB": ("Lebanon", "ME", 33.9, 35.9),
    "MG": ("Madagascar", "AF", -18.8, 46.9),
    "NC": ("New Caledonia", "OC", -21.3, 165.5),
    "TT": ("Trinidad and Tobago", "AM", 10.4, -61.3),
    "KN": ("Saint Kitts and Nevis", "AM", 17.3, -62.7),
}
# noms anglais portés aussi par des lieux américains (l'État de Géorgie, Lebanon dans le Missouri) : jamais lus seuls dans un titre
HOMONYMS = {"Georgia", "Lebanon"}


def in_region(cc: str, key: str) -> bool:
    """Vues régionales : eu, na (États-Unis et Canada), la (le reste des Amériques), as (Asie), me (Moyen-Orient), af (Afrique), oc (Océanie)."""
    r = COUNTRIES.get(cc, ("", ""))[1]
    if key == "eu":
        return r == "EU" and cc != "RU"
    if key in ("na", "la"):
        return r == "AM" and (cc in ("US", "CA")) == (key == "na")
    return r == {"as": "AS", "af": "AF", "me": "ME", "oc": "OC"}.get(key)
