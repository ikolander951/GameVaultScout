from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

_PIXMAP_CACHE: dict[tuple[str, str, int], QPixmap] = {}


def _draw_icon(painter: QPainter, name: str, color: QColor) -> None:
    pen = QPen(color, 1.85, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.NoBrush)

    if name == "compass":
        painter.drawEllipse(QRectF(2.5, 2.5, 19.0, 19.0))
        needle = QPainterPath()
        needle.moveTo(16.0, 8.0)
        needle.lineTo(13.8, 13.8)
        needle.lineTo(8.0, 16.0)
        needle.lineTo(10.2, 10.2)
        needle.closeSubpath()
        painter.drawPath(needle)

    elif name in ("shield", "shield_check", "shield_alert", "shield_x"):
        shield = QPainterPath()
        shield.moveTo(12.0, 2.5)
        shield.lineTo(19.5, 5.5)
        shield.lineTo(19.5, 11.5)
        shield.cubicTo(19.5, 16.5, 15.8, 19.8, 12.0, 21.5)
        shield.cubicTo(8.2, 19.8, 4.5, 16.5, 4.5, 11.5)
        shield.lineTo(4.5, 5.5)
        shield.closeSubpath()
        painter.drawPath(shield)
        if name == "shield_check":
            painter.drawPolyline([QPointF(8.8, 12.2), QPointF(11.1, 14.5), QPointF(15.6, 9.8)])
        elif name == "shield_alert":
            painter.drawLine(QPointF(12.0, 8.2), QPointF(12.0, 12.6))
            painter.setBrush(color)
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(12.0, 15.6), 1.05, 1.05)
        elif name == "shield_x":
            painter.drawLine(QPointF(9.5, 9.5), QPointF(14.5, 14.5))
            painter.drawLine(QPointF(14.5, 9.5), QPointF(9.5, 14.5))

    elif name == "hard_drive":
        painter.drawRoundedRect(QRectF(3.0, 4.0, 18.0, 16.0), 2.5, 2.5)
        painter.drawLine(QPointF(3.5, 14.5), QPointF(20.5, 14.5))
        painter.setBrush(color)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(7.2, 17.2), 1.0, 1.0)
        painter.drawEllipse(QPointF(10.5, 17.2), 1.0, 1.0)

    elif name == "sliders":
        for y, dot_x in ((6.0, 8.5), (12.0, 15.5), (18.0, 10.5)):
            painter.drawLine(QPointF(3.5, y), QPointF(20.5, y))
            painter.setBrush(color)
            painter.drawEllipse(QPointF(dot_x, y), 2.0, 2.0)
            painter.setBrush(Qt.NoBrush)

    elif name == "check_circle":
        painter.drawEllipse(QRectF(2.5, 2.5, 19.0, 19.0))
        painter.drawPolyline([QPointF(8.2, 12.3), QPointF(10.8, 14.9), QPointF(15.9, 9.4)])

    elif name == "alert_triangle":
        tri = QPainterPath()
        tri.moveTo(12.0, 3.2)
        tri.lineTo(21.0, 19.2)
        tri.lineTo(3.0, 19.2)
        tri.closeSubpath()
        painter.drawPath(tri)
        painter.drawLine(QPointF(12.0, 9.2), QPointF(12.0, 13.6))
        painter.setBrush(color)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(12.0, 16.4), 1.0, 1.0)

    elif name == "x_circle":
        painter.drawEllipse(QRectF(2.5, 2.5, 19.0, 19.0))
        painter.drawLine(QPointF(9.0, 9.0), QPointF(15.0, 15.0))
        painter.drawLine(QPointF(15.0, 9.0), QPointF(9.0, 15.0))

    elif name == "info":
        painter.drawEllipse(QRectF(2.5, 2.5, 19.0, 19.0))
        painter.drawLine(QPointF(12.0, 11.2), QPointF(12.0, 16.5))
        painter.setBrush(color)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(12.0, 7.8), 1.05, 1.05)

    elif name == "search":
        painter.drawEllipse(QRectF(3.5, 3.5, 13.5, 13.5))
        painter.drawLine(QPointF(15.2, 15.2), QPointF(20.5, 20.5))

    elif name == "download":
        painter.drawLine(QPointF(12.0, 3.5), QPointF(12.0, 15.2))
        painter.drawPolyline([QPointF(7.2, 10.8), QPointF(12.0, 15.6), QPointF(16.8, 10.8)])
        painter.drawPolyline([QPointF(4.0, 16.5), QPointF(4.0, 20.0), QPointF(20.0, 20.0), QPointF(20.0, 16.5)])

    elif name == "upload":
        painter.drawLine(QPointF(12.0, 15.5), QPointF(12.0, 4.0))
        painter.drawPolyline([QPointF(7.2, 8.5), QPointF(12.0, 3.7), QPointF(16.8, 8.5)])
        painter.drawPolyline([QPointF(4.0, 16.5), QPointF(4.0, 20.0), QPointF(20.0, 20.0), QPointF(20.0, 16.5)])

    elif name == "external_link":
        box = QPainterPath()
        box.moveTo(14.0, 4.0)
        box.lineTo(20.0, 4.0)
        box.lineTo(20.0, 10.0)
        painter.drawPath(box)
        painter.drawLine(QPointF(11.0, 13.0), QPointF(19.8, 4.2))
        rest = QPainterPath()
        rest.moveTo(18.0, 13.5)
        rest.lineTo(18.0, 19.5)
        rest.lineTo(4.5, 19.5)
        rest.lineTo(4.5, 6.0)
        rest.lineTo(10.5, 6.0)
        painter.drawPath(rest)

    elif name == "trash":
        painter.drawLine(QPointF(3.8, 6.2), QPointF(20.2, 6.2))
        painter.drawPolyline([QPointF(8.8, 6.2), QPointF(8.8, 3.8), QPointF(15.2, 3.8), QPointF(15.2, 6.2)])
        body = QPainterPath()
        body.moveTo(6.0, 6.5)
        body.lineTo(7.2, 20.0)
        body.lineTo(16.8, 20.0)
        body.lineTo(18.0, 6.5)
        painter.drawPath(body)
        painter.drawLine(QPointF(10.0, 10.2), QPointF(10.0, 16.2))
        painter.drawLine(QPointF(14.0, 10.2), QPointF(14.0, 16.2))

    elif name == "broom":
        painter.drawLine(QPointF(19.5, 4.5), QPointF(11.5, 12.5))
        head = QPainterPath()
        head.moveTo(9.0, 10.0)
        head.lineTo(14.0, 15.0)
        head.lineTo(7.2, 20.5)
        head.lineTo(3.5, 16.8)
        head.closeSubpath()
        painter.drawPath(head)
        painter.drawLine(QPointF(6.2, 14.0), QPointF(9.8, 17.6))

    elif name == "copy":
        painter.drawRoundedRect(QRectF(9.0, 9.0, 11.5, 11.5), 2.0, 2.0)
        back = QPainterPath()
        back.moveTo(6.2, 15.0)
        back.lineTo(4.2, 15.0)
        back.lineTo(4.2, 4.2)
        back.lineTo(15.0, 4.2)
        back.lineTo(15.0, 6.2)
        painter.drawPath(back)

    elif name == "file_export":
        doc = QPainterPath()
        doc.moveTo(14.0, 3.5)
        doc.lineTo(6.0, 3.5)
        doc.lineTo(6.0, 20.5)
        doc.lineTo(18.0, 20.5)
        doc.lineTo(18.0, 8.0)
        doc.closeSubpath()
        painter.drawPath(doc)
        painter.drawLine(QPointF(11.5, 13.5), QPointF(20.5, 13.5))
        painter.drawPolyline([QPointF(17.5, 10.5), QPointF(20.5, 13.5), QPointF(17.5, 16.5)])

    elif name == "folder":
        fld = QPainterPath()
        fld.moveTo(3.5, 5.5)
        fld.lineTo(9.5, 5.5)
        fld.lineTo(11.5, 8.0)
        fld.lineTo(20.5, 8.0)
        fld.lineTo(20.5, 19.0)
        fld.lineTo(3.5, 19.0)
        fld.closeSubpath()
        painter.drawPath(fld)

    elif name == "file":
        doc = QPainterPath()
        doc.moveTo(6.0, 3.5)
        doc.lineTo(14.0, 3.5)
        doc.lineTo(18.5, 8.0)
        doc.lineTo(18.5, 20.5)
        doc.lineTo(6.0, 20.5)
        doc.closeSubpath()
        painter.drawPath(doc)
        painter.drawPolyline([QPointF(14.0, 3.5), QPointF(14.0, 8.0), QPointF(18.5, 8.0)])

    elif name == "refresh":
        painter.drawArc(QRectF(3.5, 3.5, 17.0, 17.0), 35 * 16, 290 * 16)
        painter.drawPolyline([QPointF(16.2, 4.2), QPointF(20.2, 4.8), QPointF(19.2, 8.8)])

    elif name == "clipboard":
        painter.drawRoundedRect(QRectF(5.0, 5.0, 14.0, 16.0), 2.2, 2.2)
        painter.drawRoundedRect(QRectF(8.8, 2.8, 6.4, 3.6), 1.2, 1.2)
        painter.drawLine(QPointF(8.5, 11.2), QPointF(15.5, 11.2))
        painter.drawLine(QPointF(8.5, 15.0), QPointF(13.8, 15.0))

    elif name == "x":
        painter.drawLine(QPointF(6.0, 6.0), QPointF(18.0, 18.0))
        painter.drawLine(QPointF(18.0, 6.0), QPointF(6.0, 18.0))

    elif name == "eye":
        eye = QPainterPath()
        eye.moveTo(2.5, 12.0)
        eye.cubicTo(5.8, 6.2, 18.2, 6.2, 21.5, 12.0)
        eye.cubicTo(18.2, 17.8, 5.8, 17.8, 2.5, 12.0)
        painter.drawPath(eye)
        painter.drawEllipse(QPointF(12.0, 12.0), 2.8, 2.8)

    elif name == "eye_off":
        eye = QPainterPath()
        eye.moveTo(2.5, 12.0)
        eye.cubicTo(5.8, 6.2, 18.2, 6.2, 21.5, 12.0)
        eye.cubicTo(18.2, 17.8, 5.8, 17.8, 2.5, 12.0)
        painter.drawPath(eye)
        painter.drawLine(QPointF(4.0, 4.0), QPointF(20.0, 20.0))

    elif name == "clock":
        painter.drawEllipse(QRectF(2.8, 2.8, 18.4, 18.4))
        painter.drawPolyline([QPointF(12.0, 7.2), QPointF(12.0, 12.2), QPointF(15.5, 14.2)])

    elif name == "layers":
        top = QPainterPath()
        top.moveTo(12.0, 3.5)
        top.lineTo(20.5, 8.0)
        top.lineTo(12.0, 12.5)
        top.lineTo(3.5, 8.0)
        top.closeSubpath()
        painter.drawPath(top)
        painter.drawPolyline([QPointF(3.5, 12.2), QPointF(12.0, 16.7), QPointF(20.5, 12.2)])
        painter.drawPolyline([QPointF(3.5, 16.4), QPointF(12.0, 20.9), QPointF(20.5, 16.4)])

    elif name == "check":
        painter.drawPolyline([QPointF(5.0, 12.5), QPointF(9.6, 17.2), QPointF(19.0, 7.2)])

    elif name == "arrow_right":
        painter.drawLine(QPointF(4.5, 12.0), QPointF(19.5, 12.0))
        painter.drawPolyline([QPointF(13.5, 6.2), QPointF(19.5, 12.0), QPointF(13.5, 17.8)])

    elif name == "monitor":
        painter.drawRoundedRect(QRectF(2.8, 3.8, 18.4, 12.8), 2.0, 2.0)
        painter.drawLine(QPointF(8.0, 20.2), QPointF(16.0, 20.2))
        painter.drawLine(QPointF(12.0, 16.6), QPointF(12.0, 20.2))

    elif name == "moon":
        moon = QPainterPath()
        moon.moveTo(19.2, 13.8)
        moon.arcTo(QRectF(4.5, 4.0, 15.0, 15.5), -15, -240)
        moon.cubicTo(11.5, 13.0, 13.5, 15.2, 19.2, 13.8)
        moon.closeSubpath()
        painter.drawPath(moon)

    elif name == "sun":
        painter.drawEllipse(QPointF(12.0, 12.0), 4.2, 4.2)
        for dx, dy in (
            (0.0, -8.2),
            (0.0, 8.2),
            (-8.2, 0.0),
            (8.2, 0.0),
            (-5.8, -5.8),
            (5.8, -5.8),
            (-5.8, 5.8),
            (5.8, 5.8),
        ):
            sx = 12.0 + dx * 0.72
            sy = 12.0 + dy * 0.72
            ex = 12.0 + dx
            ey = 12.0 + dy
            painter.drawLine(QPointF(sx, sy), QPointF(ex, ey))

    elif name == "puzzle":
        piece = QPainterPath()
        piece.moveTo(4.0, 8.0)
        piece.lineTo(8.6, 8.0)
        piece.cubicTo(7.0, 3.0, 14.0, 3.0, 12.4, 8.0)
        piece.lineTo(17.0, 8.0)
        piece.lineTo(17.0, 12.2)
        piece.cubicTo(22.0, 10.6, 22.0, 17.4, 17.0, 15.8)
        piece.lineTo(17.0, 20.5)
        piece.lineTo(4.0, 20.5)
        piece.closeSubpath()
        painter.drawPath(piece)

    elif name == "play":
        tri = QPainterPath()
        tri.moveTo(7.5, 4.5)
        tri.lineTo(19.0, 12.0)
        tri.lineTo(7.5, 19.5)
        tri.closeSubpath()
        painter.setBrush(color)
        painter.drawPath(tri)

    elif name == "gamepad":
        painter.drawRoundedRect(QRectF(2.5, 6.5, 19.0, 11.5), 5.5, 5.5)
        painter.drawLine(QPointF(8.0, 9.8), QPointF(8.0, 14.8))
        painter.drawLine(QPointF(5.5, 12.3), QPointF(10.5, 12.3))
        painter.setBrush(color)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(QPointF(15.0, 13.8), 1.25, 1.25)
        painter.drawEllipse(QPointF(17.8, 10.9), 1.25, 1.25)

    elif name == "undo":
        painter.drawPolyline([QPointF(8.0, 4.5), QPointF(3.8, 8.7), QPointF(8.0, 12.9)])
        back = QPainterPath()
        back.moveTo(4.2, 8.7)
        back.lineTo(14.5, 8.7)
        back.cubicTo(22.0, 8.7, 22.0, 19.5, 14.5, 19.5)
        back.lineTo(8.0, 19.5)
        painter.drawPath(back)

    elif name == "plus":
        painter.drawLine(QPointF(12.0, 5.0), QPointF(12.0, 19.0))
        painter.drawLine(QPointF(5.0, 12.0), QPointF(19.0, 12.0))

    else:
        painter.drawEllipse(QRectF(5.0, 5.0, 14.0, 14.0))


def get_pixmap(name: str, color: str, size: int = 18) -> QPixmap:
    key = (name, color.lower(), int(size))
    cached = _PIXMAP_CACHE.get(key)
    if cached is not None:
        return cached

    dpr = 2.0
    px_size = max(16, int(round(size * dpr)))
    pm = QPixmap(px_size, px_size)
    pm.fill(Qt.transparent)
    pm.setDevicePixelRatio(dpr)

    painter = QPainter(pm)
    painter.setRenderHint(QPainter.Antialiasing, True)
    scale = size / 24.0
    painter.scale(scale, scale)
    _draw_icon(painter, name, QColor(color))
    painter.end()

    _PIXMAP_CACHE[key] = pm
    return pm


DISABLED_ICON_COLOR = "#8a94a3"  # readable on both the dark and light themes


def get_icon(name: str, color: str, size: int = 18) -> QIcon:
    icon = QIcon(get_pixmap(name, color, size))
    # Qt's own disabled variant of a white icon is invisible on a light button
    icon.addPixmap(get_pixmap(name, DISABLED_ICON_COLOR, size), QIcon.Disabled)
    return icon
