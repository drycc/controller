import re
import logging
import secrets
from django.db import models
from django.core.mail import send_mail
from django.utils.translation import gettext_lazy as _

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.template.loader import render_to_string

from rest_framework.exceptions import ValidationError
from api.utils import get_local_host, get_next_uid
from api.validators import validate_reserved_names
from api.models.base import UuidAuditedModel

User = get_user_model()
logger = logging.getLogger(__name__)


def validate_workspace_id(value):
    """
    Check that the value follows the kubernetes name constraints
    """
    match = re.match(r'^[0-9a-z]{5,}$', value)
    if not match:
        raise ValidationError("App name must start with an alphabetic character, cannot end with a"
                              + " hyphen and can only contain a-z (lowercase), 0-9 and hyphens.")
    validate_reserved_names(value)


class Workspace(UuidAuditedModel):
    id = models.SlugField(
        _("workspace name"),
        max_length=150,
        unique=True,
        validators=[validate_workspace_id],
    )
    uid = models.PositiveIntegerField(unique=True, editable=False)
    email = models.EmailField(_("email address"))

    def has_member(self, user, role=None):
        kwargs = {'user': user, 'workspace': self}
        if role:
            kwargs['role'] = role
        return WorkspaceMember.objects.filter(**kwargs).exists()

    def save(self, *args, **kwargs):
        if not self.uid:
            self.uid = get_next_uid(Workspace)
        super().save(*args, **kwargs)

    @property
    def namespace(self):
        return f"{settings.WORKSPACE_NAMESPACE_PREFIX}{self.id}"

    def __str__(self):
        return self.id


class WorkspaceMember(models.Model):
    role_choices = [
        ('admin', 'Admin'),
        ('member', 'Member'),
        ('viewer', 'Viewer'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE)
    role = models.CharField(max_length=50, choices=role_choices)
    alerts = models.BooleanField(default=True)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE)

    def __str__(self):
        return f"{self.user.username} - {self.workspace.id} ({self.role})"

    class Meta:
        unique_together = ('user', 'workspace')


class WorkspaceInvitation(models.Model):
    email = models.EmailField(_("email address"))
    token = models.CharField(max_length=128, unique=True)
    inviter = models.ForeignKey(User, on_delete=models.CASCADE)
    created = models.DateTimeField(auto_now_add=True)
    accepted = models.BooleanField(_("accepted"), default=False)
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE)

    class Meta:
        unique_together = ('email', 'workspace')

    @classmethod
    def issue(cls, workspace, inviter, email, request, **kwargs):
        user = User.objects.filter(email=email).first()
        if user and workspace.has_member(user):
            raise ValidationError("User is already a member of the workspace")
        invitation = cls.objects.filter(
            email=email, workspace=workspace, accepted=False).first()
        created = invitation is None
        if created:
            cls.objects.filter(email=email, workspace=workspace, accepted=True).delete()
            invitation = cls.objects.create(
                email=email, token=secrets.token_hex(64), inviter=inviter,
                workspace=workspace, **kwargs)
        if settings.EMAIL_HOST:
            invitation.send_email(request)
        else:
            invitation.accept()
        return invitation, created

    def accept(self):
        if not self.accepted:
            self.accepted = True
            self.save()
        user = User.objects.filter(email=self.email).first()
        if not user:
            return
        WorkspaceMember.objects.get_or_create(
            user=user, workspace=self.workspace, defaults={'role': 'member'})

    def send_email(self, request):
        cache_key = f"invitation:email:{self.email}"
        cache.add(cache_key, 0, timeout=settings.DRYCC_INVITATION_EMAIL_TIMEOUT)
        count = cache.incr(cache_key)
        if count > settings.DRYCC_INVITATION_EMAIL_LIMIT:
            raise ValidationError("Too many invitation emails, please try again later")
        domain = get_local_host(request)
        mail_subject = f'We Invite You to Join the {self.workspace.id} Workspace.'
        message = render_to_string(
            'workspace/workspace_invitation.html',
            {'domain': domain, 'invitation': self}
        )
        send_mail(mail_subject, message, None, [self.email], fail_silently=True)

    def __str__(self):
        return f"Invitation for {self.email} to join {self.workspace.id}"
