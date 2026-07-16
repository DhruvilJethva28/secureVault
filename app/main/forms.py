"""
Note forms with CSRF protection and input validation.

All forms include automatic CSRF token generation via Flask-WTF.
"""

from flask_wtf import FlaskForm
from wtforms import StringField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Length


class NoteForm(FlaskForm):
    """Form for creating and editing notes."""

    title = StringField(
        "Title",
        validators=[
            DataRequired(message="Title is required."),
            Length(max=200, message="Title must be under 200 characters."),
        ],
        render_kw={"placeholder": "Note title", "autocomplete": "off"},
    )
    content = TextAreaField(
        "Content",
        validators=[
            DataRequired(message="Content is required."),
            Length(max=10000, message="Content must be under 10,000 characters."),
        ],
        render_kw={"placeholder": "Write your note here...", "rows": 8},
    )
    submit = SubmitField("Save Note")
